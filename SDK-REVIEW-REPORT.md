# Peer Connection V5 SDK 全面代码与架构评审报告

- **评审对象**：`D:\peer-connection`（Peer Connection V5 SDK 全栈仓库）
- **评审基线**：Git HEAD `b915c71` 及当前工作区全部在途变更（含多介质会话 `continuity`、统一附近发现 `nearby`、RFCOMM 传输、Android Nearby 绑定与 `docs/multi-medium.md`）
- **评审维度**：**协议设计与安全架构（Protocol & Security）**、**易用性与开发者体验（Usability & Ergonomics）**、**代码质量、并发与内存安全（Code Quality & Safety）**
- **评审方式**：主控与 5 个 Hydrogen (`flash`) 子代理分模块并行深度审计，全部高优发现及行号均经过源码交叉核验

---

## 目录

1. [评审总览与风险统计](#1-评审总览与风险统计)
2. [工程亮点与扎实设计](#2-工程亮点与扎实设计)
3. [维度一：协议设计与安全架构评审](#3-维度一协议设计与安全架构评审)
   - [规范文档与代码实现偏差对照表](#31-规范文档与代码实现偏差对照表)
4. [维度二：SDK 易用性与开发者体验评审](#4-维度二sdk-易用性与开发者体验评审)
5. [维度三：代码质量、并发与内存安全评审](#5-维度三代码质量并发与内存安全评审)
6. [分阶段整改路线图](#6-分阶段整改路线图)

---

## 1. 评审总览与风险统计

### 1.1 覆盖范围

| 层级 | 覆盖目录 | 核心职责 |
| :--- | :--- | :--- |
| 核心协议与安全 | `crates/peer-proto`, `crates/peer-core`, `crates/peer-security`, `docs/protocol-v5.md`, `docs/multi-medium.md` | V5 帧编解码、会话状态机、SPAKE2/Noise PSK/TLS 1.3 RPK、PinStore、发现与 Bootstrap 线协议 |
| 运行时与传输 | `crates/peer-runtime`, `crates/peer-quic`, `crates/peer-platform` | Tokio SDK、`PeerSdk` 附近发现、多介质 Continuity 隧道、TCP/QUIC/RFCOMM 传输与平台抽象 |
| 跨语言绑定 | `bindings/c`, `bindings/android`, `platform/android` | C ABI 共享库与头文件、Rust JNI 桥接、Android Kotlin SDK |
| 平台驱动与原生桥 | `platform/windows`, `native/windows`, `platform/linux`, `platform/kindle`, `native/kindle` | Windows WinRT BLE / WFD / RFCOMM / DPAPI、Linux supplicant/journal、Kindle ACE BLE / `p2p0` 监管 |
| 本地 IPC / 守护 / Demo | `crates/peer-ipc`, `apps/peer-connectiond`, `apps/peerctl`, `demo/{windows,android,kindle,core}` | 认证本地 IPC、单实例守护进程与 CLI、三端真实业务调用方 |

### 1.2 问题统计汇总

| 维度 | Critical | High | Medium | Low | 合计 |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **一、协议设计与安全架构** | 2 | 5 | 7 | 0 | **14** |
| **二、SDK 易用性与开发者体验** | 0 | 8 | 1 | 0 | **9** |
| **三、代码质量、并发与内存安全** | 0 | 10 | 5 | 1 | **16** |
| **总计** | **2** | **23** | **13** | **1** | **39** |

> **核心结论**：该 SDK 在密码学原语选型（TLS 1.3 RPK、RFC 9382 SPAKE2、`Noise_NNpsk0`）、内存安全边界（核心 crate `#![forbid(unsafe_code)]`、C/Rust 编译期 ABI 校验、Kindle `libace_bt.so.1` 防劫持加载）及崩溃恢复意识上具备很高的工程水准。但随着近期**多介质连续性会话（Continuity）**与**统一附近发现（`PeerSdk`）**的引入，当前暴露出三类最突出的系统性问题：
> 1. **核心数据面与切换可靠性漏洞**：`Actor` 队列满静默丢弃 `Call`/`PipeOpen`、`run_io` 提前取消 `write_frames` 丢尾部响应、Continuity `Synchronize` 失败误毁旧健康路径、`HandoffSession` 将 QUIC 退化为单流 8 KiB 逐块 flush 隧道；
> 2. **高层 API 与真实消费端割裂**：Windows / Android / Kindle 三个 Demo 仍全部停留在旧版 `connect_selected` / `AndroidDiscoverySession`，未能迁移到 `PeerSdk`，且 Rust / C / Android 三端 API 能力与错误处理极不对称；
> 3. **平台原生层与运维边界缺陷**：Windows `Global\` 互斥体普通用户拒访、`thread_local` 析构调 `CoUninitialize()` 死锁隐患、Android `is_bonded` 在 API < 37 恒为 `false`、Kindle `p2p0` 缺崩溃恢复机制、`peer-ipc` 冷启 `powershell.exe` 10+ 次。

---

## 2. 工程亮点与扎实设计

1. **严格的无 `unsafe` 核心与密码学原语落地**
   - `crates/peer-proto/src/lib.rs:3`、`crates/peer-core/src/lib.rs:3`、`crates/peer-platform/src/lib.rs:2`、`crates/peer-ipc/src/lib.rs:6`、`bindings/c/src/context.rs:1` 均启用 `#![forbid(unsafe_code)]`，确定性状态机与 I/O 彻底解耦。
   - `crates/peer-security/src/tls.rs:34-42, 131-167, 372-408` 强制 TLS 1.3、RFC 7250 Raw Public Key、唯一 ALPN `peer-connection/5`、44 字节规范 DER Ed25519 SPKI 精确校验，并禁用会话恢复、Ticket、0-RTT 与 TLS 1.2 签名。
   - `crates/peer-security/src/noise/state.rs:81-150` 对 `Noise_NNpsk0_25519_ChaChaPoly_SHA256` 的实现严格遵循规范并防御 `u64::MAX` nonce 耗尽；`crates/peer-security/src/storage/noise_psk.rs:382-442` 将 `(local_peer_id, remote_peer_id, epoch)` 绑定至 PSK 封装 AAD。
2. **完备的信任撤销传播与 QUIC 早到数据防护**
   - `crates/peer-runtime/src/transport.rs:657-732` 通过 `trust_epoch` + `Admissions` 确保 `revoke()` 实时中断在途握手与既有会话；`crates/peer-runtime/src/nearby/rows.rs:128-166, 591-617` 严格禁止已识别 pin 路径降级回匿名流程。
   - `crates/peer-quic/src/admission.rs:29-117, 252-293` 与 `crates/peer-quic/src/lib.rs:136-144` 在应用层 `accept` 前隔离新流、拦截早到数据（`EarlyData`）并精确预留控制流与并发流窗口余量。
3. **跨语言 ABI 编译期校验与底层防劫持纵深**
   - `native/windows/pt_wfd_types.hpp:20` 与 `platform/windows/src/wfd.rs:125-133`、`native/kindle/ace_bt_abi.h:217-320` 建立了完备的编译期结构体大小与偏移 `static_assert` / `const assert!`。
   - `native/kindle/helper.c:117-274` 逐级 `openat(..., O_NOFOLLOW | O_CLOEXEC)` + SHA-256 白名单 + `dladdr1` 符号归属校验加载 `libace_bt.so.1`；`platform/linux/src/journal.rs:197-297` 使用 `O_NOFOLLOW`、`create_new`、`sync_all` + 父目录 `fsync` + 抽象命名空间 Unix 套接字互斥锁。
   - `bindings/c/src/lib.rs:34-40, 48-60` 与 `platform/android/src/jni_api.rs:392-443` 在全部 FFI/JNI 边界严格 `catch_unwind`，`bindings/android/consumer-rules.pro:1-15` 完整覆盖全部 15 个 JNI 反射类。

---

## 3. 维度一：协议设计与安全架构评审

### `[P-01]` [Critical] `Actor::deliver` 与 `DirectPath::incoming_pipes` 在事件队列满时静默丢弃 `Call` / `PipeOpen` 并可连锁杀会话

- **位置**：
  - `crates/peer-runtime/src/session.rs:841-850, 1239-1246, 1518-1563`
  - `crates/peer-runtime/src/transport/multipath.rs:90-105`
- **问题分析**：
  - `Actor::deliver_notification`（`session.rs:1518-1527`）在 `self.events`（容量 64）满时，会将通知缓存在 `self.pending_notification` 并在 `Actor::run`（`1243` 行）暂停消费 `incoming`，实现背压。
  - 但同一函数中紧随其后的 `SessionEvent::Call`（`1539` 行）和 `SessionEvent::PipeOpen`（`1562` 行）却直接调用 `let _ = self.events.try_send(...)`；QUIC 原生管道接收循环 `DirectPath::incoming_pipes`（`multipath.rs:97`）同样是 `let _ = events.try_send(...)`。
  - 当应用层因突发通知填满 64 槽位、紧接着到达一个 `Call` 或 `PipeOpen` 时，该请求会被**静默丢弃**；丢弃立刻触发 `Guard::drop -> abandon()`（`session.rs:841-850`）向对端回发拒绝/重置（`ABANDONED`）。若此时 `abandonment` 队列（容量 64）也满，`Guard::abandon()` 第 `848` 行会执行 `self.stop.send_replace(true)`，**直接杀死整条会话**。
- **修复建议**：
  - 将 `Actor::pending_notification: Option<Event>` 泛化为 `pending_event: Option<Event>`，对 `Notification`、`Call`、`Pipe` 统一通过 `pending_event` 实施反压。
  - `DirectPath::incoming_pipes` 应使用 `events.send(...).await`（并在 `select!` 中监听会话关闭/撤销信号）。

---

### `[P-02]` [Critical] `run_io` 在对端 EOF 后提前取消 `write_frames` 导致尾部响应丢失，且全句柄释放被误记为 `Failed`

- **位置**：
  - `crates/peer-runtime/src/session.rs:1019-1033, 1125-1146, 1244-1255`
- **问题分析**：
  1. `run_io`（`1132-1136` 行）将 `actor`、`write_frames` 和 `read_frames` 并列于同一个 `tokio::select!`。当对端发送最后一帧（例如 `Ping`、`Call` 或半关闭请求）后随即关闭写端（EOF），`decode_frames` 返回 `Ok(())` 并 drop `incoming`；`actor` 处理完该帧并把回复写入 `outgoing` 通道后，在下一轮循环读到 `incoming.recv() == None`（`1244` 行）立刻返回 `Ok(())`。由于 `select!` 任意分支结束即取消其余分支，**`write_frames` 会被当场取消**，停留在通道或写缓冲中尚未 `flush` 的尾部响应帧直接丢失。
  2. `Actor::run`（`1248-1250` 行）在应用层 drop 全部 `ConnectedPeer`/`Pipe` 句柄时，`requests.recv()` 返回 `None`，执行 `req.ok_or(Error::Disconnected)?` 以错误退出，导致 `CloseReason` 被记录为 `CloseReason::Failed(Arc::new(Error::Disconnected))`（`1026` 行），混淆了正常本地释放与传输故障。
- **修复建议**：
  - `actor` 正常退出时先关闭 `outgoing` sender，等待 `write_frames` 排空并 `flush` 完所有已入队帧后再结束 `run_io`。
  - 区分“全部本地句柄已 drop”与“异常断开”，前者应收敛为 `CloseReason::Local` 或 `EndOfStream`。

---

### `[P-03]` [High] Continuity 路径切换在 `Synchronize` 失败时销毁原本健康的活跃路径（违背文档保证）

- **位置**：
  - `crates/peer-runtime/src/continuity.rs:430-443, 458-502`（对照 `docs/multi-medium.md:78`）
- **问题分析**：
  - 当新路径完成 12 字节 `PCS1` 探测后（`continuity.rs:471-478`），状态机立刻执行 `previous = active.take()` 挂起原健康路径、推进 `generation` 并启动 `recovery_timeout` 倒计时，进入 `Attempt::synchronize`。
  - 若 `SYNC` 交换因短暂抖动或 `PROBE_TIMEOUT`（5s）失败，第 `481` 行无条件执行 `drop(previous.take())`，直接销毁原本完好的旧路径并迫使会话跌入 `PathState::Recovering(generation)`（`498` 行）。
  - 同时，`Attempt::progress`（`432-441` 行）仅在 `Phase::Probe` 监听 `reply.closed()`，未在 `Phase::Synchronize` 响应调用方取消（如上层 `HANDSHAKE = 10s` 超时），易造成双端对当前活跃路径的认知撕裂，直至 15 秒 `STALL` 超时。这直接违背 `docs/multi-medium.md:78` *“Failed probes leave a working path intact.”* 的设计承诺。
- **修复建议**：
  - 仅在 `Progress::Synchronized(Ok(path))` 且 `accept_ack` 成功后才 `drop(previous)`；若 `Synchronize` 遇到非 `InvalidData` 瞬态错误且 `previous` 仍在，应恢复 `active = previous.take()`、`deadline = None` 和 `PathState::Active`（注意需区分逻辑 generation 提交点与探测 generation）。

---

### `[P-04]` [High] `HandoffSession`（`PeerSdk` / `connect_selected`）强制单流隧道 + 每 8 KiB 逐块 `flush()` + 零合并 ACK

- **位置**：
  - `crates/peer-runtime/src/transport/mobile.rs:277, 290-298`
  - `crates/peer-runtime/src/continuity/wire.rs:18, 168-221`
  - `crates/peer-runtime/src/continuity.rs:134-137, 177-185, 309-314`
- **问题分析**：
  1. **丧失 QUIC 原生多流**：`PeerRuntime::promote`（`mobile.rs:290-298`）在重建逻辑 `ConnectedPeer` 时硬编码 `PathSetup::TcpOnly`。这意味着通过高层 `PeerSdk`、`connect_selected`、`start_session`/`accept_session` 获得的连接，即使底层跑在 QUIC 上，所有 `Call`/`Notify`/多条 `Pipe` 全部塞进单条 `peer.session/1` 流（`has_quic_path()` 恒为 `false`，`quic_stats()` 恒为 `None`），引入跨流队头阻塞（HoL Blocking）。
  2. **三层帧嵌套 + 8 KiB 逐块 `flush()`**：在 TCP/RFCOMM 上形成“外层 V5 Frame（512 KiB 窗）→ Continuity（11B 头 + 8 KiB 分片 + 512 KiB 重放窗）→ 内层物理 V5 Pipe（512 KiB 窗）”。`continuity/wire.rs:18, 209, 218-221` 每次只发最多 8 KiB `DATA` 就立即 `write.flush().await`，使底层 `write_frames` 的 128 KiB 批处理（`session.rs:1188`）完全失效。
  3. **零阈值 ACK 放大**：`wire.rs:168-171` 只要 `local != state.ack()` 就优先于 `DATA` 立即发送并 `flush` 一个 18 字节 `ACK`。双向大吞吐时每收 8 KiB 或应用每次 `poll_read` 都会触发独立 `ACK + flush`（对比 `peer-core` TCP `PipeCredit` 的 32 KiB 合并阈值）。
  4. **`poll_flush` 语义弱化**：`continuity.rs:177-185` 直接返回 `Poll::Ready(Ok(()))` 而不等待已入队数据被写出。
- **修复建议**：
  - 在 `continuity/wire.rs` 中将 `CHUNK` 扩大（如 32~64 KiB）或批量拼接多个 `DATA` 记录后统一 `flush()`；为 `ACK` 引入消费阈值（如 32 KiB 或读缓冲排空）+ 延迟合并机制（类似 `peer-core`）。
  - 为不需要迁移或纯 QUIC 直连场景提供不套单流隧道的配置选项，并在 `README.md` 醒目提示 `PeerSdk` 会话的多流与吞吐权衡。

---

### `[P-05]` [High] D2 `discovery ID` 与 PCD6 `peer_hint` 使用公开 `PeerId` 作 HMAC 密钥，存在跨网络/跨轮次永久追踪风险

- **位置**：
  - `crates/peer-runtime/src/transport.rs:59-77`
  - `crates/peer-runtime/src/discovery.rs:114-123`
  - 对照 D1：`crates/peer-security/src/storage/discovery.rs:32-46`
- **问题分析**：
  - 旧版 D1（`storage/discovery.rs:32-46`）使用**双方私有共享密钥 `Noise PSK`** 派生发现标签，仅已配对且未撤销的对端能识别广播，第三方无法关联设备身份。
  - 新版 D2（`transport.rs:64`）与 PCD6（`discovery.rs:117`）直接以**公开的 `PeerId`**（Ed25519 SPKI SHA-256）作为 HMAC 密钥：`salt || HMAC(PeerId, domain || salt)[..4]`。
  - 任何曾经获知该设备公钥摘要的实体（包括**已被 `revoke` 撤销信任的前对端**，或曾在明文 `PairHelloA/B`/TLS 握手中旁听到的局域网观察者），均可离线验证所有 BLE D2 广播与 UDP PCD6 报文，在设备轮换 BLE MAC、切换 Wi-Fi 网络后依然**永久追踪其物理行踪与在线状态**。
- **修复建议**：
  - 恢复使用双方共享秘密（如从 `Noise PSK` 派生的发现密钥）生成已知对端提示，与纯随机单轮匿名 `round_id` 解耦；若因架构取舍必须保留公钥可验证提示，应在 API/安全文档中明确列为隐私威胁模型，且仅在用户显式打开 Picker 前台页面时限时开启广播。

---

### `[P-06]` [High] BLE 周边端收到未认证 `LinkReady` / `PCR2` 后停扫并阻塞 5~15 秒，易遭近场单点 DoS

- **位置**：
  - `crates/peer-runtime/src/nearby/ble.rs:145-148, 177-232`
  - `crates/peer-platform/src/discovery.rs:437-440, 510-555`
- **问题分析**：
  - 任意近场未认证 BLE 设备连上受害者 GATT 触发 `LinkReady` 后，`nearby/ble.rs:177-183` 设置 `self.incoming = Some(...)`，随后 `poll()`（`146-148` 行）直接短路进入 `poll_incoming()`，**彻底停止 BLE 扫描且停止消费 `self.radio.next_event()`**。
  - 若攻击者再发送一个从受害者明文广播抄来的合法格式 20 字节 `PCR2`，`ble.rs:203-206, 227-228` 会进入长达 **15 秒**的 `std::thread::sleep(30ms)` 忙等循环，期间既无法察觉攻击者已断开（`LinkClosed` 积压在驱动队列里甚至导致 `BleFailure::Overflow`），也无法接收其他合法设备连接；15 秒后报错重启整个 BLE 驱动。若发送非法 `PCR2`（`id[..4] == [0; 4]`），则会立即报错重启驱动。
- **修复建议**：
  - 移除 `self.incoming` 全局单槽阻塞模式：收到未认证 `LinkReady`/`PCR2` 时继续驱动 `self.radio.next_event()` 保持扫描与链路状态监听（处理 `LinkClosed`/`Failed`）；单个入站链接超时或畸形只断开该链接，不重启整个 BLE 驱动。

---

### `[P-07]` [High] `NoiseResponder` 防重放缓存仅存内存 256 条，且全局 `AttemptWindow` 易被低速包耗尽

- **位置**：
  - `crates/peer-security/src/storage.rs:191`
  - `crates/peer-security/src/storage/noise_psk.rs:14-16, 21-47, 78-106`
  - `crates/peer-security/src/noise.rs:140-156`
- **问题分析**：
  1. `Noise_NNpsk0` 首包 `Init` 不含服务端新鲜随机数，防重放完全依赖内存中的 `confirmed_inits`（上限 `REPLAY_WINDOW = 256`）。进程重启或 256 次握手淘汰后，截获的旧 `Init` 可被重放进入 `NoiseResponder::reply` 并消耗 `AttemptWindow`（后续 `confirm()` 失败不会退还配额）。
  2. `noise_attempts` 是全设备共享的 `32 次 / 10 秒` 全局限流器（`noise_psk.rs:15-16`）。任意未认证攻击者每 10 秒发送 32 个随机 48 字节包（3.2 包/秒），每次还会迫使响应方遍历最多 32 个 PSK 尝试解密，即可令**所有合法已配对设备**的 BLE 恢复持续返回 `RateLimited`。
- **修复建议**：
  - 持久化近期 `confirmed_inits`（或随 epoch 滚动的紧凑过滤器），并对限流配额按连接源/待定候选或已知设备做分桶隔离，防止未认证噪音饿死合法对端。

---

### `[P-08]` [Medium] `Supervisor` 服务端串行 `replace()` 致 10 秒队头阻塞；客户端 `redial` 遇单路径协议错误即永久终止恢复

- **位置**：
  - `crates/peer-runtime/src/transport/mobile.rs:721-727, 755-787, 827-840`
- **问题分析**：
  1. **服务端队头阻塞**：`Supervisor::run`（`721-727` 行）在 `while let Some(peer) = rx.recv().await` 中同步 `.await` `timeout(HANDSHAKE, self.replace(peer, None))`（10s）。一旦一条垂死旧链路完成 TLS 后卡住不发 `PCJ1`，后续从更快通道（如新 LAN）连入的恢复连接将被卡死 10 秒直至客户端自身超时。
  2. **客户端过度终止**：`authentication_failed(&error)`（`827-840` 行）把 `Error::Protocol(_)`、`Error::Io(InvalidData)` 和 `Error::Quic(Protocol)` 也视为认证失败。恢复阶段（`773-776` 行）若首条候选路径（如已变更分配给陌生主机的旧 LAN IP）返回协议错误，`redial` 直接 `return;` 退出并关闭整个逻辑会话，**不再尝试后面的蓝牙 RFCOMM 等备用候选**。
  3. **串行候选拨号延迟**：`redial`（`755-783` 行）按优先级串行等待每个候选最长 10 秒 `HANDSHAKE`，若主路径黑洞丢包，将浪费 10 秒才尝试次优路径。
- **修复建议**：
  - 服务端使用有界并发 `JoinSet` 处理入站 `replace`，按更高 `generation` 抢占淘汰旧握手；
  - 客户端区分“真实身份/信任撤销（`UntrustedPeer`/TLS `UnknownIssuer`）”与“单候选协议不匹配（`Protocol`/`InvalidData`）”，后者仅移除该候选并继续尝试其他路径。

---

### `[P-09]` [Medium] QUIC 与 TCP 载体语义及规范不对等（ID 奇偶、拒绝诊断、错误码 `1` 冲突、`compact` 限额）

- **位置**：
  - `crates/peer-quic/src/lib.rs:90, 854, 922-935, 963-980`
  - `crates/peer-quic/src/admission.rs:286-289, 303`
  - `crates/peer-quic/src/stream.rs:13, 160-166, 197-202`
  - `crates/peer-runtime/src/session.rs:27, 588-599, 997`
  - `crates/peer-core/src/session.rs:119`
- **问题分析**：
  1. **Pipe ID 奇偶违背规范**：`docs/protocol-v5.md:66` 要求发起方分配奇数 ID、响应方分配偶数 ID；但 `peer-quic/src/lib.rs:854` 使用 `raw.0.id().index() + 1`，双方均发出 `1, 2, 3...`，且 `admit_pipe`（`admission.rs:303`）未校验奇偶性。
  2. **读完定长即 drop 触发虚假 `Rejected(1)`**：`RecvStream::drop`（`stream.rs:160-166`）仅在观察到 EOF 时置 `finished = true`；若应用层读满已知长度 N 字节后直接 drop `PipeReader`，会向对端发送 `STOP_SENDING(ABORT = 1)`，而 `session.rs:588-599` 将重置码 `1` 映射为 `Error::Rejected { code: 1, message: "" }`。
  3. **错误码 `1` 三重冲突**：`QUOTA_CODE = 1`（`peer-core/src/session.rs:119`）、`ABANDONED = 1`（`peer-runtime/src/session.rs:27`）与 QUIC 底层 `ABORT = 1`（`peer-quic/src/stream.rs:13`）共用同一数字，上层无法分辨原因；且 `PendingPipe::drop` 发送 `ABORT = 1`，`pipe_rejection`（`peer-quic/src/lib.rs:922-935`）只识别 `>= 0x010000`，导致丢弃报价时两端行为不一致。
  4. **`compact` 配额不一致**：`open_compact` 将 QUIC `max_pipes` 限制为 `4`（`peer-quic/src/lib.rs:90`），但 TCP 路径 `Core::new_with_link`（`session.rs:997`）仍硬编码 `MAX_PIPES = 16`。
- **修复建议**：
  - 按客户端/服务端角色生成 QUIC Pipe 奇偶 ID 并在接收端校验；建立协议系统保留错误码注册表（区分 `QUOTA_EXCEEDED`、`ABANDONED` 与内部 `STREAM_ABORT`）；让 `Core` 支持可配 `max_pipes` 对齐 `compact` 模式。

---

### `[P-10]` [Medium] `Core::receive` 在 `controls` 队列满时发送超额拒绝反而切断整条会话

- **位置**：
  - `crates/peer-core/src/session.rs:711-722, 791-797, 829-837`
  - `crates/peer-runtime/src/session.rs:1245, 1273-1275`
- **问题分析**：
  - 当本地 `self.controls` 因发送突发 `Notify`/`Call`/`PipeCredit` 达到 `MAX_QUEUED_CONTROLS = 64` 时，若远端恰好发来第 33 个 `Call` 或第 17 个 `PipeOpen`，`Core::receive` 尝试向 `controls` 压入自动拒绝帧（`794` / `830` 行），结果 `enqueue()` 返回 `Err(SessionError::QuotaExceeded)`，被 `Actor::deliver_frame` 当作连接级致命错误，**直接断开整条健康的物理连接**。
- **修复建议**：
  - 为协议层自动生成的拒绝回包（`Error`/`PipeReject`）提供与 `Ping -> Pong` 同级的独立回包路径（受 `INBOUND_QUEUE` 反压），避免与本地应用发起的 `Notify` 争夺 64 槽配额而误杀会话。

---

### `[P-11]` [Medium] 局域网 `PCD6` 请求表与 `Rows` 易被占满；`reachable()` 探测消耗对端握手槽且假 LAN 公告可阻断 BLE 回退

- **位置**：
  - `crates/peer-runtime/src/nearby/lan.rs:339-349, 376-414`
  - `crates/peer-runtime/src/nearby/rows.rs:274-288`
  - `crates/peer-runtime/src/nearby.rs:311-333`
- **问题分析**：
  1. `lan.rs:347-349` 的 `requests` 上限 32 项（15s TTL）、`rows.rs:274-288` 上限 256 行（15s TTL），开启配对时同网段任意设备发伪造包即可填满槽位。
  2. `lan::Active::reachable`（`lan.rs:376-401`）通过直接发起 TCP 三次握手后立刻丢弃连接来探测可达性，不发 `PCV5` 前导。对端 `Host` 会接受该连接并占用一个入站握手槽位（Kindle `compact` 模式每载体仅 **2 个**握手槽，`README.md:168`），产生无意义的失败握手。
  3. `nearby.rs:326-333`：若同网段攻击者伪造匹配已知对端 `PeerId` 的 `PCD6 Announce`（利用 `[P-05]` 可构造任意合法 `peer_hint`）并开放任意 TCP 端口，`reachable()` 命中后立刻 `round.stop_ble()`，随后 `lan.connect()` 在 mTLS 失败时直接报错终止，**不回退到原本可用的 BLE 路径**。
- **修复建议**：
  - 为 `lan.requests` 增加单 IP 限额，`Rows` 淘汰时优先保护已匹配本地 pin 的设备；
  - 在 `lan.connect()` 尚未弹出用户配对交互前若因连接/认证目标不符失败，保留回退至备选路径的能力，或延后 `stop_ble()` 至 LAN 认证成功。

---

### `[P-12]` [Medium] 多媒介/发现/Bootstrap 全线缺乏 IPv6 支持，V5 帧与 512 KiB 窗口缺乏演进协商

- **位置**：
  - `crates/peer-runtime/src/transport/mobile.rs:546-552`
  - `crates/peer-proto/src/bootstrap/payload.rs:264`
  - `crates/peer-runtime/src/nearby/lan.rs:58-64`
  - `crates/peer-proto/src/lib.rs:14-15, 367-375`
  - `crates/peer-core/src/session.rs:112`
- **问题分析**：
  - `PCM1` 硬编码 `117` 字节定长与 8 个 7 字节 IPv4 槽位（`mobile.rs:546` 遇非 IPv4 直接报错），`PCD6`（`lan.rs:58`）与 `BootstrapOffer`（`payload.rs:264`）也仅支持 `Ipv4Addr`，与 `docs/protocol-v5.md:205` 对 PCD5 支持 IPv6 scope 脱节。
  - V5 帧格式没有能力协商字段，`reserved != 0`、`version != 5` 或未知 `MessageType` 一律致命断开，TCP 512 KiB 窗口隐式绑定在空载荷 `PipeAccept` 中（`docs/protocol-v5.md:83-85` 已记录升级 128 KiB → 512 KiB 会破坏互通）。
- **修复建议**：
  - 规划 V6 或 `PCM2` 时引入 TLV 扩展机制、地址族标识（支持 IPv6）与显式窗口/特性位协商，避免未来任何参数调优都必须做全端 flag-day 强升级。

---

### `[P-13]` [Medium] `PCV5\x01` 仅凭 5 字节即消耗单次邀请；`FirstPair` 单边落盘中断后无法经 `PeerSdk` 重配对

- **位置**：
  - `crates/peer-runtime/src/transport.rs:1600-1609`
  - `crates/peer-runtime/src/transport/first_pair.rs:117, 138-145, 214-221`
- **问题分析**：
  - 监听端收到 `PCV5\x01` 5 字节即调用 `lock(pairing).take()?` 消耗本次邀请，同网段任意探测连接即可废掉 2 分钟配对码。
  - `FirstPair` 中客户端先执行 `commit_first_as_client` 再发 `STORED`，若此时断链导致服务端未落盘，客户端将永久保留该对端 pin；下次通过 `PeerSdk` 重试时客户端认定对端已配对（拒绝回退配对），服务端则拒绝未 pin 连接，且 `FirstPair` 的 `check_first_pin`（`first_pair.rs:117`）禁止覆盖，陷入必须手工 `revoke` 才能脱困的僵局。
- **修复建议**：
  - 在 `PeerSdk` / 文档与错误码中明确暴露“单边信任不对称”的恢复引导，或在用户显式二次确认下允许受控重配对覆盖。

---

### `[P-14]` [Medium] Local IPC 协议在 Windows 侧缺对端进程校验、无结构化错误与版本协商帧

- **位置**：
  - `crates/peer-ipc/src/lib.rs:149, 185-189, 262-264, 407-409`
  - `crates/peer-ipc/src/wire.rs:77-79`
- **问题分析**：
  - Unix 端（`lib.rs:400`）校验 `peer_cred().uid()`，但 Windows 端使用 `127.0.0.1:0` TCP 监听（`lib.rs:185-189`）且 `configure_stream` 仅调用 `set_nodelay(true)`，本机其他用户/低权限沙箱进程均可向该回环端口建连消耗 `MAX_PENDING` 准入名额。
  - 协议版本/Magic 不匹配（`wire.rs:77-79`）与 `operations` 满载（`lib.rs:262-264`）均静默断连；错误响应仅传静态枚举串（`lib.rs:149`），丢失根因上下文。
- **修复建议**：
  - Windows 本地 IPC 迁移至带专属用户 DACL 的 Named Pipe；IPC 错误响应升级为结构化 `{ code, message }`，并在版本不匹配/超载时返回明确错误帧。

---

### 3.1 规范文档与代码实现偏差对照表

| 规范条目 | 文档声明 | 源码实际行为 | 偏差结论 |
| :--- | :--- | :--- | :--- |
| **Decoder 内存分配策略** | `docs/protocol-v5.md:45-46`：使用定容暂存缓冲，仅在收到完整合法帧后才分配返回负载 | `crates/peer-proto/src/lib.rs:395-398`：收到第 1 字节负载即按 `payload_len`（最大 65,520B）动态 `reserve_exact` | **不一致** |
| **Continuity 切换失败保活** | `docs/multi-medium.md:78`：*“Failed probes leave a working path intact.”* | `crates/peer-runtime/src/continuity.rs:471-501`：`Probe` 后 `Synchronize` 失败会 `drop(previous)` 破坏原路径 | **不一致（见 `[P-03]`）** |
| **QUIC Pipe ID 奇偶分配** | `docs/protocol-v5.md:66`：发起方奇数 ID，响应方偶数 ID | `crates/peer-quic/src/lib.rs:854` 使用 `index() + 1`，双方均产出 `1, 2, 3...` 且未校验奇偶 | **不一致（见 `[P-09]`）** |
| **QUIC 拒绝错误码** | `docs/protocol-v5.md:169-171`：原生拒绝发 `0x010000 + code` | `PendingPipe::reject` 符合；但 `PendingPipe::drop` 发 `ABORT = 1`，对端无法识别为 `Rejected(1)` | **部分不一致（见 `[P-09]`）** |
| **IPv6 支持范围** | `docs/protocol-v5.md:205`：支持 IPv6 及 scope | 仅直连与 PCD5 支持；PCD6、`PCM1`、`BootstrapOffer` 全部硬编码 IPv4 | **范围受限（见 `[P-12]`）** |
| **SPAKE2 / Noise / Exporter** | `docs/protocol-v5.md:122-130`、`docs/multi-medium.md:74-77` | `pairing.rs:75-90`、`noise/state.rs`、`transport.rs:33` 与 `peer-quic/src/lib.rs:799` | **一致** |

---

## 4. 维度二：SDK 易用性与开发者体验评审

### `[U-01]` [High] 三大真实 Demo 全部未迁移至 `PeerSdk`，暴露出高层 API 与真实场景的结构性脱节

- **位置**：
  - `crates/peer-runtime/src/nearby.rs:56-64, 144, 186`
  - `demo/windows/src/app.rs:223-243, 331-333`、`demo/windows/src/discovery.rs:80-391`
  - `demo/kindle/agent/src/app/connection.rs:209-211`、`demo/kindle/agent/src/app/discovery.rs:47-197`
  - `demo/android/app/src/main/java/io/peerconnection/transferdemo/DiscoveryWorkflow.kt:47-55, 138-142`
- **问题分析**：
  - 仓库中 Windows、Android、Kindle 三个官方 Demo **无一使用 `PeerSdk`**，仍全部调用旧版 `PeerRuntime::connect_selected` / `AndroidDiscoverySession` 并各自手写数百行 BLE 发现与轮询状态机。根本原因在于 `PeerSdk` 缺少真实产品必须的 3 项关键能力：
    1. **选定设备后再动态授权/准备无线路由**：`PeerSdk::new`/`automatic` 要求发现前即传入静态 `ConnectionRoute`/`WifiDirectOptions`，但 Windows P2P 必须在用户选定 Android 设备后，才向用户弹窗确认临时切换网卡并准备 `Station`。
    2. **定向 BLE 邀请（Directed Invite）**：Android 作为 `GROUP_OWNER` 无法主动拨号，必须向选定客户端发送定向 BLE 邀请（`discovery.invite(candidate)`）等待对方回连，`PeerSdk` 完全没有对应接口。
    3. **UI 必需的认证就绪态与防碰撞短码**：`Device`（`nearby.rs:56-64`）仅暴露 `possible_peer`，未暴露 `D1Authentication`（`Wait`/`Pair`/`Resume`/`Unavailable`）和用于三端 UI 辨识的 `nonce` 短码/碰撞标记，导致三端全靠手写碰撞逻辑。
- **修复建议**：
  - 为 `Device` 补全认证就绪状态与短码/碰撞展示字段；为 `PeerSdk` 增加定向邀请与“选定对端后的异步路由授权/准备回调”，并将三个 Demo 迁移至 `PeerSdk` 作为黄金验证标准。

---

### `[U-02]` [High] Rust SDK 入口点割裂、双重 `close()` 语义陷阱与构造器能力残缺

- **位置**：
  - `crates/peer-runtime/src/lib.rs:18, 25, 29-31`
  - `crates/peer-runtime/src/nearby.rs:93, 126, 176-196`
  - `crates/peer-runtime/src/bootstrap/production/live.rs:278-283, 309-311`
  - `crates/peer-runtime/src/session.rs:259-261`
  - `crates/peer-runtime/src/bootstrap/handoff.rs:170-176`
- **问题分析**：
  1. **入口过多且层级模糊**：建连存在 `PeerSdk`、`PeerRuntime::connect_selected`、`PeerRuntime::client().connect/pair/connect_bluetooth`、`host/host_quic` + `start_session/accept_session` 4 套重叠 API。
  2. **`Deref` 导致的双重 `close()` 陷阱**：`nearby::Connection` 是 `HandoffSession` 的别名（`nearby.rs:126`），其 `Deref<Target = ConnectedPeer>`（`live.rs:278-283`）导致同时存在异步消耗式的 `HandoffSession::close(self) -> Result<(), Error>`（`live.rs:309-311`）和同步借用式的 `ConnectedPeer::close(&self)`（`session.rs:259-261`）。一旦用户通过借用或 `Deref` 调到同步 `close()` 并直接 drop，后台无线租约 `cleanup` 任务不会被等待，释放错误将被静默吞掉。
  3. **类型与构造器短板**：`Device::id()`（`nearby.rs:93`）返回裸元组 `(u64, u64)` 而非强类型 `DeviceId`；`PeerSdk::automatic`（`nearby.rs:186`）强制要求急切传入 `Arc<dyn BleDriver>`，缺少 `.with_wifi_direct(...)` 构造器，导致“Wi-Fi Direct 自动模式”与“懒加载 BLE 工厂”无法组合；`bootstrap::Error`（`bootstrap.rs:33`）与 `peer_runtime::Error`、`bootstrap::Invitation`（`bootstrap.rs:23`）与 `transport::Invitation`（`lib.rs:29`）重名。
- **修复建议**：
  - 将 `ConnectedPeer::close(&self)` 重命名为 `request_close(&self)` 或移除易混淆 `Deref`；引入 `DeviceId` 新类型；增加 `PeerSdk::with_wifi_direct(...)` 统一组合配置。

---

### `[U-03]` [High] `PeerSdk::discover()` 独占 `&mut PeerSdk`，连接失败即销毁整轮发现且 `accept()` 丢失选项

- **位置**：
  - `crates/peer-runtime/src/nearby.rs:231-260, 274-295, 392-407, 625-667`
- **问题分析**：
  1. `Discovery<'a>(&'a mut PeerSdk)`（`nearby.rs:625`）持有对 `PeerSdk` 的独占可变借用，调用方无法在持续拉取 `discovery.next_event()` 更新 UI Picker 的同时并发执行 `sdk.connect(device)`、`sdk.accept()` 或 `sdk.stop_discovery()`，也无法将 `Discovery` 移入 `'static` 异步任务。
  2. `Discovery::next()`（`633-639` 行）每个 `row` 仅返回首次 `Upsert`；若某设备随后变为 `incoming == true` 或追加了 LAN/BLE 路径，`next()` 不会通知，照抄 `README.md:98` 的开发者极易踩坑；同时 `README.md:109` 示范未强调必须处理 `DiscoveryEvent::Merged`。
  3. `connect_by_id`（`295` 行）在连接开始前即 `self.round.take()`。即便配对码输错或单次拨号超时，整轮发现状态已不可逆销毁，选择同一列表中的另一台设备会直接返回 `Error::Disconnected`。
  4. `accept()`（`392-407` 行）在每次连接消费 `self.round` 后，下一次调用会用硬编码默认 `self.discover()`（`ble: true, udp: true`）重建发现，丢失调用方先前通过 `discover_with_options` 指定的 LAN-only/BLE-only 配置。
- **修复建议**：
  - 让 `Discovery` 成为拥有独立控制通道的 `'static` 句柄（提供 `discovery.connect(device)` / `discovery.stop()`）；在 `PeerSdk` 中记住默认 `DiscoveryOptions`；允许在单次连接失败且无线状态允许时恢复或优雅重启发现轮次。

---

### `[U-04]` [High] `peer_runtime::Error` 缺 `#[non_exhaustive]`、错误语义过度折叠且泄漏内部 `SharedDial`

- **位置**：
  - `crates/peer-runtime/src/lib.rs:34-66, 105-118`
  - `crates/peer-runtime/src/bootstrap/production.rs:402-407, 419`
  - `crates/peer-runtime/src/bootstrap/ble.rs:447-462`
- **问题分析**：
  - `Error` 未标记 `#[non_exhaustive]`，未来新增变体均构成 SemVer 破坏性变更。
  - **无法程序化区分核心业务失败**：用户主动取消（`live.rs:390, 515`、`production.rs:419`、`wireless.rs:188`）全部返回 `Error::Disconnected`；所有 SPAKE2/Noise/策略/帧格式认证错误在 `production.rs:402-407` 被折叠为 `Error::Io(PermissionDenied)`；所有 `BleFailure` 在 `bootstrap/ble.rs:447-462` 被压扁为 `Error::Io`。消费端（如 `demo/windows/src/app.rs:63-71`、`demo/kindle/agent/src/app/connection.rs:275-282`）被迫猜测错误类型，向用户展示笼统报错。
  - **内部实现泄漏**：`Error::SharedDial(Arc<Self>)`（`lib.rs:50`）把并发拨号去重机制暴露给所有调用方；`from_dial`（`106-117` 行）仅解包 4 个简单变体，导致调用方直接 `match err { Error::Rejected { .. } => ... }` 时会漏判嵌套在 `SharedDial` 内的拒绝错误。
  - `PeerSdk`、`ConnectedPeer`、`Pipe`、`PipeReader`、`PipeWriter`、`Host`、`HandoffSession` 等核心公开句柄均未实现 `Debug`。
- **修复建议**：
  - 为 `Error` 添加 `#[non_exhaustive]`，新增 `Error::Cancelled`、细化认证/BLE 错误变体并消除或封装 `SharedDial`（或提供 `.root_cause()` 与分类谓词方法如 `is_cancelled()` / `is_auth_failed()` / `is_retryable()`）；为核心句柄实现 `Debug`。

---

### `[U-05]` [High] `next_event()` 死锁陷阱、同步阻塞 `connect_selected` 与 `Pipe` 隐式 Drop 风险

- **位置**：
  - `crates/peer-runtime/src/session.rs:240-256, 466-468, 708-726, 840-851, 1239-1243`
  - `crates/peer-runtime/src/session/pipe_io.rs:90-118`
  - `crates/peer-runtime/src/bootstrap/production.rs:39-58`
  - `crates/peer-runtime/src/nearby.rs:385, 616-622`
- **问题分析**：
  1. **不拉事件即全连接死锁**：调用方哪怕只想把 `ConnectedPeer` 当纯 RPC Client 调用 `call()`，只要没有并发排空 `next_event()`，对端突发 64 条 `Notify` 就会卡死 `Actor` 的 `incoming.recv()`，连 `call()` 的 `Reply` 也被永久阻塞。
  2. **Blocking 线程池饥饿**：`PeerRuntime::connect_selected` 是同步阻塞 API 并内部执行 `rt.block_on(...)`（在 Tokio 异步线程调用会直接 panic）；而 `PeerSdk::connect_ble`（`nearby.rs:385`）将其连同长达 60s 的用户配对码输入回调 `with_pairing` 放进 `spawn_blocking`。在 `compact` 模式仅 4 个 blocking 线程（`README.md:168`）的设备上，极易与 `PinStore`/`ResumableFile`/RFCOMM 争抢导致线程池饥饿。
  3. **`Pipe` 缓冲与 Drop 陷阱**：`Pipe` 未直接提供 `.flush().await`（仅 `AsyncWrite` trait 提供）；`TcpWriter::buffer_write`（`pipe_io.rs:90-118`）入队即返回 `Poll::Ready(Ok(n))`，若 `write_all` 后未 `flush()`/`finish()` 直接 drop 不仅丢数据还会触发 `Reset(ABANDONED)`；`TcpWriter::write_all`（`session.rs:708-726`）不具备 `select!` 取消安全性。
- **修复建议**：
  - 异步化 `connect_selected` 与配对回调（避免阻塞 Tokio blocking pool）；在 `Pipe` 上直接暴露 `flush()`；提供内置的事件分发/自动丢弃通知选项，降低纯 RPC 客户端使用门槛。

---

### `[U-06]` [High] C ABI 锁竞争阻断动态邀请、功能代差严重且生命周期契约繁琐

- **位置**：
  - `bindings/c/include/peer_connection.h:16-17, 59-67, 83-96, 105-185`
  - `bindings/c/src/lib.rs:157-192, 263-289`
  - `bindings/c/src/context.rs:50, 179-196`
- **问题分析**：
  1. **`host_accept` 锁死 `invite`**：`Resource::Host(AsyncMutex<Host>)`（`context.rs:50`）让 `pc_v5_host_accept` 在整个等待接入期间持有互斥锁（`lib.rs:264`），导致运行期调用 `pc_v5_invite` 或 `pc_v5_enable_discovery` 必然返回 `PC_V5_BUSY`（对比 Android JNI `platform/android/src/jni_api.rs:693, 725` 已将 `InvitationIssuer` 拆出独立存储）。
  2. **能力严重滞后于 Rust SDK**：缺失 `peer_id` 查询、`revoke`、`paired_peers`、`close_invitation`、QUIC 监听地址查询、`PeerSdk` 附近发现与多介质迁移、RFCOMM、密钥保护、`ResumableFile` 与 `TlsPolicy`/`QuicConfig`。
  3. **错误诊断全丢失**：`Outcome::error`（`context.rs:179-196`）将 `Io`/`Quic`/`Security`/`Session`/`InvitationUnavailable` 全部折叠为 `PC_V5_FAILED (8)` 且 `data = NULL`。
  4. **句柄与 ABI 摩擦**：`PC_V5_REQUEST_LIMIT=64` / `PC_V5_HANDLE_LIMIT=128` 硬编码不可配；`Call` 和 `Offer` 句柄在 `reply`/`accept_pipe`/`reject_pipe` 消费后仍要求额外调用 `pc_v5_release`；大量修改内部状态的函数签名却接收 `const pc_v5_runtime *`；`pc_v5_event` 缺 `struct_size` 字段且含隐式填充。
- **修复建议**：
  - 拆分 `InvitationIssuer` 解除 `accept`/`invite` 互斥并补齐 `pc_v5_peer_id` / `pc_v5_revoke` / `pc_v5_close_invitation`；在错误事件 `data` 中携带 UTF-8 诊断文本并细化 `PC_V5_INVITATION_UNAVAILABLE` 状态码；提供 `pc_v5_runtime_shutdown` 唤醒阻塞轮询。

---

### `[U-07]` [High] Android Kotlin SDK 入口分裂、参数不自洽、非惯用轮询 API 与构建/权限负担

- **位置**：
  - `bindings/android/src/main/java/io/peerconnection/android/AndroidPeerSdk.kt:74, 82, 163-222, 253-315, 328-349, 398-424`
  - `bindings/android/src/main/java/io/peerconnection/android/AndroidDiscoverySession.kt:78-90`
  - `bindings/android/src/main/java/io/peerconnection/android/AndroidNearbyDiscovery.kt:91-101`
  - `bindings/android/src/main/java/io/peerconnection/android/TransportPermissions.kt:10-36`
  - `bindings/android/src/main/java/io/peerconnection/android/SystemAndroidWireless.kt:177, 209-214`
  - `bindings/android/build.gradle.kts:11, 30`、`bindings/android/src/main/AndroidManifest.xml:8-15`
  - `platform/android/src/android.rs:383-393`、`platform/android/src/jni_api.rs:412-443, 550-602, 1219`
- **问题分析**：
  1. **双入口互斥且默认身份目录分裂**：`open()`（`L283-315`）默认目录 `"peer-v5"`，调用 `startDiscovery()` 会抛 `IllegalStateException`；`openForHandoff()`（`L253-276`）默认目录仍为遗留名 `"peer-demo-v1"`，未启 `LEGACY_BLE` 致 `startBle()` 失败。混用会静默生成两套设备身份。
  2. **`prepareWireless` 无法准备公开枚举 `GROUP_CLIENT`**：`prepareWireless` 未暴露 `frequencyMhz`（`jni_api.rs:566-577` 从未赋值），而 `android.rs:383-393` 与 `SystemAndroidWireless.kt:177` 强制要求 `P2pClient` 具备合法频段与 `preserveUplink`，传入必败。
  3. **`discover()` 同名重载歧义与非 Kotlin 惯用 API**：`discover(InetSocketAddress)`（一次性 UDP 探测返 `List<String>`）与 `discover(AndroidDiscoveryOptions, ...)`（长生命周期 BLE+UDP 会话返 `AndroidNearbyDiscovery`）同名不同义；所有事件接口均需手写 `while` 调 `nextEvent()` 而无 `Flow<T>`；含 `ByteArray` 的 `data class`（`AndroidPeerEvent.Notification`/`Call`、`NativePeerEvent`）未重写 `equals`/`hashCode`。
  4. **取消语义不统一**：`AndroidPeerHost.accept`（`L328`）、`AndroidDiscoverySession.nextEvent`（`L78`）、`AndroidPeerSdk.nextBleEvent`（`L237`）未接入 `operationIo`，协程取消无法中断长达 120s 的 JNI 阻塞；而 `AndroidPipe.write`/`finish` 超时或取消却会直接毁掉整个双向 `AndroidPipe`（连同读半部）。
  5. **构建与权限门槛过高**：`build.gradle.kts:11` 硬编码预览版 `compileSdk = 37`，`L30` 将 `no.nordicsemi.android:ble:2.11.0` 作为传递依赖强加消费端；`AndroidManifest.xml` 漏声明 `ACCESS_LOCAL_NETWORK`、`TransportPermissions` 缺少双角色 `nearbyRuntimePermissions()`，`SystemAndroidWireless.hasPermission()`（`L209-214`）在 Android 13+ 仍强制要求精确定位权限与系统定位总开关；`AndroidEd25519Signer`（`AndroidKeystore.kt:59-93`）缺少 `@RequiresApi(33)` 标注且未接入主流程。
- **修复建议**：
  - 合并统一 `open()` 入口与默认目录，剔除 `"peer-demo-v1"`；重命名 Nearby `discover` 为 `startNearbyDiscovery`；提供 `Flow` 封装与全路径 `operationIo` 取消支持；补齐 Manifest/权限辅助方法并评估放宽 API 33+ 定位强校验。

---

### `[U-08]` [High] 跨平台驱动语义不一致，且 `peer-connectiond` / `peerctl` 缺失多介质能力与诊断透传

- **位置**：
  - `platform/kindle/src/group/driver.rs:65` vs `platform/windows/src/driver.rs:738-742` vs `platform/linux/src/driver.rs:389-393`
  - `apps/peer-connectiond/src/main.rs:161-166, 258-265, 413-429`
  - `apps/peer-connectiond/src/platform.rs:23, 101-115`、`apps/peer-connectiond/src/lib.rs:13-15`、`apps/peer-connectiond/src/session.rs:151-195`
  - `apps/peer-connectiond/src/p2p.rs:179-195, 254, 441`
  - `apps/peerctl/src/main.rs:178-185, 224-229, 280-297, 307-333`
- **问题分析**：
  1. **跨平台 `WifiRole` 语义分裂**：凭据加入已有 P2P GO 在 Kindle 必须传 `WifiRole::LegacySta`（`group/driver.rs:65`），而 Windows/Linux 使用 `WifiRole::P2pClient`；Windows `WindowsRfcomm` 隐式强依赖 Tokio 上下文而同 crate 其他驱动纯同步。
  2. **Daemon 能力残缺**：Windows `platform.rs` 打开了 `self.ble` 却仅在状态里打印布尔值，daemon 无法执行 BLE/Nearby 发现与连接；默认监听 `127.0.0.1`，数据面写死 256 KiB `"echo"`；Windows P2P 角色无法运行时切换，硬绑定启动环境变量 `PEER_WFD_*`。
  3. **CLI 体验缺陷**：`peerctl`（`224-229` 行）把所有本地 I/O 错误（未启动/权限错/超时）全部吞成一句 `"daemon IPC request failed"`；`invite --output`（`178-185` 行）先在 daemon 激活一次性邀请再写本地文件，写失败会泄漏已激活邀请；`read_code()`（`280-297` 行）交互等待 stdin 无任何提示。
- **修复建议**：
  - 统一跨平台凭据加入 GO 的角色抽象；为 `peerctl` 透传具体 `io::ErrorKind` 与结构化服务端错误，并在 `invite --output` 发请求前校验路径可写；规划将 `PeerSdk` 接入 `peer-connectiond`。

---

### `[U-09]` [Medium] 消费端被迫重复实现千行应用层传输协议与轮询胶水，`start_session` 存在 `Clone` 所有权漏洞

- **位置**：
  - `crates/peer-runtime/src/session.rs:49-50`、`crates/peer-runtime/src/transport/mobile.rs:220-241, 347-363`
  - `demo/core/src/session.rs`、`demo/core/src/session/transfer.rs`
  - `demo/android/app/src/main/java/io/peerconnection/transferdemo/DemoSession.kt`、`TransferViewModel.kt:53-60, 261-333`
  - `demo/kindle/agent/src/app/connection.rs:78-88, 209-258`、`demo/windows/src/network.rs:60-81`
- **问题分析**：
  - `start_session` / `accept_session` 文档要求传入独占且全新的 `ConnectedPeer`，但 `ConnectedPeer` 派生了 `Clone`（`session.rs:49`），编译期和运行期均未阻止调用方保留克隆继续收发，导致与 `Tunnel`（`mobile.rs:347-363`）抢占事件或在 `Tunnel::drop` 时误关连接。
  - Rust 端（`demo/core`）与 Android Kotlin 端（`DemoSession.kt`）各自用近千行代码重复实现了完全相同的消息/文件分块/进度/SHA-256 校验/取消去重状态机，且各端充斥 `25ms`/`40ms`/`50ms`/`80ms`/`150ms`/`200ms` 轮询循环。
- **修复建议**：
  - 在 `ConnectedPeer` 内引入原子接管标志防止已被 `promote` 接管的克隆继续操作；评估将标准化的“消息 + 可取消/带进度流式文件传输”抽为 SDK 官方上层扩展模块并透出至 JNI/Kotlin。

---

## 5. 维度三：代码质量、并发与内存安全评审

### `[Q-01]` [High] Android `AndroidRfcomm::is_bonded` 在 API < 37 恒返 `false`，API 37+ 仅判非空未验绑定状态

- **位置**：`platform/android/src/rfcomm.rs:143-186`（关键在 `L153-155`、`L172-180`）
- **证据与风险**：
  - `L153`：`if sdk < 37 { return Ok(false); }` 令 Android 10–16（当前全部已发布主流系统）上自动经典蓝牙回退永久失效。
  - `L172-180`：API 37+ 调用 `device.getBondStatus(TRANSPORT_BREDR)` 返回 `android/bluetooth/BondStatus` 对象，随后 `L180` 直接返回 `Ok(!status.is_null())`，未检查实际绑定状态是否为 `BOND_BONDED`，若框架对未绑定/绑定中设备返回非空 `BondStatus` 对象将发生误判。
- **修复建议**：API 37+ 读取并比对 `BondStatus` 的真实绑定枚举值；明确 API < 37 的降级文档或结合已知绑定设备列表提供受控配置。

---

### `[Q-02]` [High] Android `prepareWireless` 脱离结构化并发且仅 `catch (Exception)`，遇 `Error` 永久挂起协程

- **位置**：
  - `bindings/android/src/main/java/io/peerconnection/android/AndroidPeerSdk.kt:204-222`
  - `bindings/android/src/main/java/io/peerconnection/android/AndroidHandoffEnvironment.kt:65`
  - `bindings/android/src/main/java/io/peerconnection/android/AndroidHandoffSession.kt:77`
- **证据与风险**：
  - `prepareWireless` 在 `suspendCancellableCoroutine` 内用无父 `Job` 的 `CoroutineScope(Dispatchers.IO).launch` 调用 `NativeBridge.prepare(...)`，但 `L215` 仅 `catch (failure: Exception)`。一旦发生 `UnsatisfiedLinkError`、`NoClassDefFoundError` 或 `OutOfMemoryError` 等 `java.lang.Error`，`continuation` 永不被恢复，调用协程永久挂起。
- **修复建议**：改为 `withContext(Dispatchers.IO)` 结合结构化取消，或捕获 `Throwable` 恢复 `continuation` 后再决定是否重抛严重 `VirtualMachineError`；替换已弃用单参 `resume(scope) { ... }` 重载。

---

### `[Q-03]` [High] C ABI `pc_v5_runtime_close` 与阻塞中 `pc_v5_poll` 存在并发 UAF；`pc_v5_event` 值拷贝易致 Double-Free

- **位置**：
  - `bindings/c/src/lib.rs:108-139`
  - `bindings/c/src/context.rs:343-355`
  - `bindings/c/tests/consumer.c:15-26, 124`
- **证据与风险**：
  - `pc_v5_runtime_close`（`lib.rs:111`）直接 `drop(Box::from_raw(context))`，而 `pc_v5_poll` 通过 `Condvar::wait_timeout_while` 阻塞等待且没有唤醒接口；任何并发关闭调用都会立刻引发 UAF。
  - `pc_v5_event.data` 持有裸指针化的 Rust `Box<[u8]>`（`lib.rs:122`），即使官方测试 `consumer.c:15-26, 124` 也在按值返回和赋值 `pc_v5_event`。拷贝后重复 dispose 会导致 **Double-Free**，未 dispose 再次 `poll` 覆盖指针会导致内存泄漏。
- **修复建议**：新增 `pc_v5_runtime_shutdown` 置停止标志并唤醒全部 `Condvar` 等待者；在 `pc_v5_poll` 写入前检查或文档强约束禁止值拷贝并提供清晰所有权辅助宏/函数。

---

### `[Q-04]` [High] Windows WFD 跨进程锁使用 `Global\` 命名空间，非提权桌面进程必报 `ERROR_ACCESS_DENIED`

- **位置**：`native/windows/pt_wfd_platform.cpp:264-275`（关键在 `L268-270`）
- **证据与风险**：
  - `CreateMutexW(&security.attributes, FALSE, LR"(Global\peer-connection.WFD.)" + sid + L"." + adapter)` 要求 `SeCreateGlobalPrivilege`（默认仅管理员/Session 0 服务拥有）。普通未提权桌面用户进程调用 `pt_wfd_open_v3` 会直接收到 `ERROR_ACCESS_DENIED`，令 Windows WFD / STA 切换完全不可用。
- **修复建议**：普通桌面会话改用 `Local\` 前缀（互斥体名已包含当前用户 `sid`），或仅在检测到具备全局权限/Session 0 时使用 `Global\` 并在权限不足时回退 `Local\`。

---

### `[Q-05]` [High] `peer_connection_windows.cpp` 在 `thread_local` 析构中调用 `CoUninitialize()`，存在 OS Loader Lock 死锁风险

- **位置**：`native/windows/peer_connection_windows.cpp:91-114`
- **证据与风险**：
  - `ensure_apartment()` 使用 `thread_local ApartmentLifetime`，其析构函数在线程退出或 DLL 卸载时通过 TLS/FLS 回调执行 `CoUninitialize()`（`107` 行）。此时持有 Windows OS Loader Lock，微软明确禁止在此期间调用 `CoUninitialize()`，极易在 Rust 线程池或短生命周期线程退出时触发死锁或崩溃。
- **修复建议**：改用每次 FFI 调用的局部 RAII 守卫，或将 WinRT/COM 操作统一派发到内部专用 MTA 工作线程并在退出线程主体（Loader Lock 之前）显式反初始化。

---

### `[Q-06]` [High] Kindle `group.sh` 缺少崩溃恢复，被强杀后 `p2p0` 与锁目录永久锁死直至重启

- **位置**：
  - `platform/kindle/src/group.sh:75-80, 99-100, 159-163`
  - `platform/kindle/src/group/supervisor.rs:235-247`
- **证据与风险**：
  - `group.sh` 仅靠 `trap finish EXIT` 删除 `p2p0` 和 `/var/run/peer-connection-kindle-group`。若遇到 OOM `SIGKILL` 或 `supervisor.rs:241-244` 在收尾超时 16s 后主动 `child.kill()`，`p2p0` 与锁目录均会残留，导致此后所有 `--preflight`/`--lease-only` 永久报错失败，只能重启 Kindle。
- **修复建议**：引入类似 Linux `journal.rs` 的持久化租约/PID 校验或抽象域套接字互斥锁，启动前检测旧持有者是否已死并执行幂等的 `p2p0` 与锁目录清理。

---

### `[Q-07]` [High] Windows RFCOMM `accept()` 取消竞态丢连接、阻塞式 SDP 不可取消及 `Drop` 同步 RPC

- **位置**：`platform/windows/src/rfcomm.rs:203-239, 284-292, 456-482`
- **证据与风险**：
  1. `accept()`（`456-474` 行）在 Future 取消后立刻释放 `self.accepting` 锁，但 `spawn_blocking` 内的 `ws::accept` 若刚返回连接会因任务丢弃而静默关闭已建连接，且会与下一次 `accept()` 并发调用同一监听套接字的 `ws::accept`。
  2. `dial()`（`286-288` 行）使用 `port = 0` 调用 `ws::connect` 触发蓝牙 SDP 查询，在 Winsock `AF_BTH` 下即使设为非阻塞也可能长时间同步阻塞，无法被 `Cancel` 及时打断。
  3. `Listener::drop`（`477-482` 行）直接在调用线程（可能为 Tokio Worker）同步执行 `WSASetServiceW(..., RNRSERVICE_DELETE)` RPC；`local_radio(None)`（`203-239` 行）在多适配器下只取首个不验状态。
- **修复建议**：将 `accept` 后台句柄存入 `Listener` 串行收敛；分离可超时 SDP 查询或独立线程注销；提供显式异步关闭避免 `Drop` 内同步 RPC。

---

### `[Q-08]` [High] Windows `peer-ipc` 每次 ACL 操作冷启 `powershell.exe`（启动 ≥10 次），且未复用原生 Win32 DACL 实现

- **位置**：
  - `crates/peer-ipc/src/storage/windows.rs:46-154`
  - `crates/peer-ipc/src/storage/windows_acl.ps1:1-75`
  - 对比：`demo/windows/src/state.rs:110-222`
- **证据与风险**：
  - `windows.rs:68-112` 每次目录/文件安全创建或校验均冷启动一次 `powershell.exe` 并丢弃 `stdout`/`stderr`（全部报错折叠为 `PermissionDenied`）。仅 `peer-connectiond` 启动即触发 **≥10 次** PowerShell 冷启动，每次 `peerctl` 再触发 2 次；不仅启动缓慢，在启用 AppLocker/WDAC 或受限 PowerShell 策略的企业 Windows 环境还会直接失效。
  - 同时 `storage/windows.rs:46-66` 仅校验祖先目录非重解析点，未像 Unix 端校验祖先属主/ACL。
- **修复建议**：将 `demo/windows/src/state.rs:110-222` 中已经验证过的 `windows-sys` 原生 Win32 SDDL/DACL 与 `GetSecurityInfo` 逻辑下沉至 `peer-ipc` 替代 `windows_acl.ps1`，并保留真实 OS 错误码。

---

### `[Q-09]` [High] `peer-connectiond` 存在 `group.wifi` 崩溃残留、`mutations` 跨网络持锁及主循环背压阻塞 `Shutdown`

- **位置**：
  - `apps/peer-connectiond/src/p2p.rs:239-246, 279-286`
  - `apps/peer-connectiond/src/main.rs:289-299, 519, 530, 594, 685-687, 721-725`
  - `apps/peer-connectiond/src/hotspot/windows.rs:23-29, 62-109`
- **证据与风险**：
  1. **崩溃后永久无法启动**：`p2p.rs:285` 用 `write_private_new` 创建 `group.wifi` 且仅在 `Drop` 删除（`241` 行）；进程崩溃/强杀残留后下次 GO 启动必然失败。
  2. **跨网络 I/O 持全局写锁**：`main.rs:289-299` 中 `pair()` 跨过 `gateway_host` 和 `runtime.client().pair(...)` 全程持有 `app.mutations`，导致任一缓慢配对期间，其他无关对端的 `Disconnect`（`519` 行）和 `Unpair`（`530` 行）全部报 `Failure::Capacity`；且若 `pair` 落盘后 `start_session` 因容量满失败，将留下客户端报错但本机已写 pin 的“半配对”状态。
  3. **主循环满载锁死管理指令**：`main.rs:685` 当 `requests.len() >= task_limit`（Kindle 仅 4 个）时停止回收 `clients`，连 `Shutdown`/`Status`/`Disconnect` 也无法进入 `dispatch()`；`hotspot/windows.rs:62-109` 持锁执行最长 5s 轮询阻塞 `Invite`，且 `Drop` 直接 `abort` 而未优雅停机。
- **修复建议**：在拿到 `instance.lock` 单实例锁后安全清理遗留 `group.wifi`；将 `app.mutations` 缩窄为内存/持久化提交临界区并按 `PeerId` 细化互斥；为管理类控制命令（`Shutdown`/`Status`/`Disconnect`）保留独立通道。

---

### `[Q-10]` [High] `connect_by_id` 超时取消不等待后台任务释放硬件；`Host` 清理不完整且 `dial_endpoint`/`revoke` 锁粒度过大

- **位置**：
  - `crates/peer-runtime/src/nearby.rs:295-350, 371-385, 599-606`
  - `crates/peer-runtime/src/transport.rs:268-317, 657-732, 895-902, 1021-1029, 1560-1565`
- **证据与风险**：
  1. `connect_by_id`（`nearby.rs:347-349`）使用外部 `timeout_at` 取消 `operation` 时，`Round::drop`（`599-606` 行）和 `worker`（`spawn_blocking`）均**不等待** BLE 线程或 `selected_async_worker` 退出即立刻返回 `Timeout`，紧接着重试 `discover()` 会与仍在释放无线电/WFD 互斥体的后台线程冲突。
  2. `Host::drop`（`transport.rs:1021-1029`）未 abort `listeners` 任务；`Host::set_nearby_invitation`（`895-902` 行）未先清理已过期的旧 `offer`，会导致过期邀请持续阻断新邀请设置。
  3. `dial_endpoint`（`276-282` 行）持异步 `Mutex` 跨 `.await` 调 `spawn_blocking` 串行化全部同族 QUIC 拨号；`revoke`/`commit`（`660, 714` 行）在 `spawn_blocking` 中持 `admissions` 锁同步写磁盘，阻塞全 runtime 并发入站/出站认证准入。
- **修复建议**：超时后显式异步等待 `round.stop().await` 和后台清理收敛再返回；`set_nearby_invitation` 先淘汰过期 `offer`；将 `PinStore` 磁盘 I/O 与 `admissions` 锁解耦、`dial_endpoint` 改用 single-flight/无锁初始化。

---

### `[Q-11]` [Medium] `Reassembler::push` `u16` 溢出（Debug Panic）、`PlainUdp` 越界风险与 `Endpoint::new` 静默改写配置

- **位置**：
  - `crates/peer-proto/src/bootstrap.rs:384`
  - `crates/peer-quic/src/plain_udp.rs:64-67`
  - `crates/peer-quic/src/lib.rs:344-347`
- **证据与风险**：
  - `bootstrap.rs:384`：`if fragment.sequence != self.completed + 1` 在 `completed == u16::MAX` 时 Debug 模式直接 panic，应改为 `checked_add(1)`。
  - `plain_udp.rs:64-67` 未校验 `bufs.is_empty()`/`meta.is_empty()` 直接访问 `[0]`。
  - `peer-quic/src/lib.rs:344-347` `Endpoint::new` 静默将调用方传入的 `UdpBackend::Auto` 强改为 `Native` 而不报错。
- **修复建议**：使用 `checked_add(1)` 与非空切片检查；`Endpoint::new` 遇到不支持重绑定的 `UdpBackend::Auto` 应返回明确 `Error::Config`。

---

### `[Q-12]` [Medium] Windows 原生 BLE/WFD 稳定性与安全缺陷

- **位置**：
  - `native/windows/ble_central.cpp:32, 204, 321-331, 372-373, 411-414, 453-458`
  - `native/windows/peer_connection_windows.cpp:198, 535, 658-665, 852, 957-964`、`platform/windows/src/ffi.rs:203, 295-303`
  - `native/windows/pt_wfd_platform.cpp:152-165, 824-846, 1040, 1218`、`platform/windows/src/driver.rs:572-575`
- **证据与风险**：
  1. **BLE Central 停机泄漏与写超时竞态**：`ble_central.cpp` 中 `stop_timeout` 仅 `2250ms`，小于 `stop_watcher (2250ms) + 不可取消 CCCD 卸载 (1000ms)`，超时后为防 `std::terminate` 只能永久泄漏 `g_central`；`central::write()` 与内部 `await_operation` 共用 `2s` 超时，边界抖动即置 `retired = true` 误杀连接。
  2. **粗粒度锁与锁内 WinRT**：`ffi.rs::calls` 与 C++ `g_ble_lifecycle` 在 v5 双模发现下跨角色串行阻塞 2s；`peer_connection_windows.cpp:658-665` 持 `g_mutex` 调用 `SessionStatus()`/`MaxPduSize()`。
  3. **WFD 恢复窗口过窄与异常跳过清理**：`restoreStation`（`pt_wfd_platform.cpp:1040`）等待 3s 静默期后仅给 `WlanConnect` 留 2s（易触发 `Timeout`，且 `driver.rs:572-575` 对 `Timeout` 不重试）；`release()`（`824-838` 行）前序 `cancel()` 抛异常会跳过 `stopNotification()` 与状态清零。
  4. **Journal 安全与脏 DLL 重入**：`Journal`（`153-163` 行）信任 `%LOCALAPPDATA%` 环境变量，且目录已存在时不验属主/DACL/重解析点；`ffi.rs:295-303` `Dll::drop` 重置 `RADIO_OWNED`，但 DLL 被 `GET_MODULE_HANDLE_EX_FLAG_PIN` 永久钉住，异常停机后允许二次加载复用脏状态。
- **修复建议**：缩短/可取消化 CCCD 卸载并扩大 `stop_timeout` 与外层写超时余量；将 WinRT 属性读取移出 `g_mutex`；给 `WlanConnect` 独立恢复预算并在 `release()` 中用 `exception_ptr` 保障全步骤清理；改用 `SHGetKnownFolderPath` + 重解析点/DACL 校验；让 `nl_shutdown()` 返回停机健康状态决定是否允许重入。

---

### `[Q-13]` [Medium] Android JNI 与 BLE / Wi-Fi Direct 控制器缺陷

- **位置**：
  - `platform/android/src/jni_api/nearby.rs:127-147, 350-385`
  - `platform/android/src/android.rs:339-349, 713-726`、`platform/android/src/jni_api/live_handoff.rs:257-267`
  - `bindings/android/src/main/java/io/peerconnection/android/BleReceiverScanner.kt:42, 90, 102, 120`
  - `bindings/android/src/main/java/io/peerconnection/android/BleProtocolClient.kt:213-219`
  - `bindings/android/src/main/java/io/peerconnection/android/BleSenderPeripheral.kt:380-385`
  - `bindings/android/src/main/java/io/peerconnection/android/WifiDirectController.kt:49, 214`
- **证据与风险**：
  1. `startNearby`（`nearby.rs:350-354`）吞掉 `RadioAdmission::acquire` 冲突错误静默回退；`NearbyRoute`（`133-145` 行）在连接存活期间每 250ms `spawn_blocking` 跨 JNI 轮询 `available()` 耗电。
  2. `AndroidPlatform::java`（`android.rs:339-349`）与 `Callbacks::invoke`（`live_handoff.rs:257-267`）缺少 `with_local_frame` 保护，且 `exception_clear()` 前未提取 Java 异常类名与消息；`android.rs:719-723` 出错路径漏清零明文 Java `byte[]`。
  3. `BleReceiverScanner`（`L42, L102`）未对可空 `manager` 判空致 NPE，`finally` 中 `stopScan`（`L90, L120`）未用 `runCatching` 保护；`BleProtocolClient.open()`（`L213-219`）未捕获 MTU 超时异常降级；`BleSenderPeripheral.disconnect`（`L380-385`）未移除 `peers` 条目可能占满 `MAX_PEERS = 8`；`WifiDirectController.kt:49` 未检查 `manager.initialize()` 返回 `null`。
- **修复建议**：将 `NativeNearbyLan` 改为 `NetworkCallback.onLost` 事件驱动通知；统一收敛 JNI 辅助层使用 `with_local_frame` 并保留异常文本；修复上述 Kotlin 控制器空指针、异常覆盖与连接表泄漏。

---

### `[Q-14]` [Medium] Kindle `start_scan` 失败泄漏子进程；多平台 `Drop` 长时同步阻塞异步线程

- **位置**：
  - `platform/kindle/src/ble.rs:172-180, 382-394`
  - `platform/windows/src/hotspot.rs:74, 117, 128-130`、`platform/windows/src/driver.rs:620-635`
  - `platform/linux/src/driver.rs:477-481`、`platform/kindle/src/group/supervisor.rs:145, 178-182, 235-247`
- **证据与风险**：
  - `platform/kindle/src/ble.rs:175` 仅在 `if dynamic && result.is_err()` 时调用 `self.stop(generation)`，非动态扫描（`start_scan`）下发 `START` 失败时跳过清理，导致子进程残留且后续 `start_scan` 持续返回 `AlreadyExists`。
  - Windows `hotspot.rs`（无超时 WinRT `.join()`）、`driver.rs`（5-10s WLAN 恢复 `join`）、Linux `driver.rs`（10s `cleanup`）、Kindle `supervisor.rs`（16s `reap()`）与 `ble.rs`（8s 子进程清理）均在 `Drop` 中长时间同步阻塞，极易饿死 Tokio 异步 Worker。
- **修复建议**：对 `start_mode` 统一在 `result.is_err()` 时清理并保留原始错误；为 `hotspot.rs` WinRT 等待增加超时，将所有重型 `Drop` 清理收口到显式异步关闭或确保仅在 blocking 线程池析构。

---

### `[Q-15]` [Medium] 核心路径级联 Panic 风险、巨型单文件、逻辑重复与高频轮询

- **位置**：
  - `.lock().expect()`/`.unwrap()` 级联 panic：`crates/peer-runtime/src/session.rs:86, 603, 628, 889, 922, 1445, 1583, 1606, 1619`、`crates/peer-runtime/src/continuity.rs:249`、`crates/peer-runtime/src/nearby/rows.rs:291, 295, 318, 332-333, 368`、`crates/peer-quic/src/admission.rs:45, 61, 78, 130`、`platform/windows/src/{ffi.rs, ble.rs, driver.rs, legacy_sta.rs}`
  - 巨型文件：`crates/peer-runtime/src/session.rs`（2331 行）、`crates/peer-runtime/src/transport.rs`（1943 行）、`native/windows/pt_wfd_platform.cpp`（1690 行）、`crates/peer-quic/src/lib.rs`（985 行）、`crates/peer-platform/src/discovery.rs`（926 行）、`crates/peer-runtime/src/transport/mobile.rs`（865 行）
  - 重复实现：`transport.rs:1802` (`blocking`) vs `nearby.rs:616` (`worker`)；`first_pair.rs:294-310` vs `provisioning.rs:191-203`；`production.rs:409-423` vs `wireless.rs:192-205`；`peer-security/src/bootstrap/channel.rs:44-50, 508-566` vs `peer-proto/src/bootstrap/payload.rs`
  - 高频无效轮询：`crates/peer-runtime/src/nearby.rs:593`（250ms 固定睡眠循环，应改用下一条过期时间戳 `sleep_until`）、`production.rs:418` / `wireless.rs:196`（25ms 轮询取消回调，应改用 `watch` 通知）
- **修复建议**：统一使用抗 poison 的 `crate::lock(...)`；按职责拆分 `session.rs` / `transport.rs` 并合并公共辅助函数；将定时轮询改为事件驱动或精确 `sleep_until`。

---

### `[Q-16]` [Low] 其余安全、内存与平台细节防御项

- **敏感内存与缓存优化**：
  - `crates/peer-runtime/src/transport.rs:736-740, 1031-1042`：`Invitation.code` 使用普通 `String` 而非 `Zeroizing`，堆内存残留明文配对码。
  - `crates/peer-runtime/src/session.rs:1595-1598`：TCP `ReceiveBuffer` 收到第 2 个哪怕 1 字节的 `PipeData` 即一次性 `reserve_exact` 完整 512 KiB，多管道小流量下易造成 8 MiB 内存浪费。
  - `crates/peer-runtime/src/nearby/rows.rs:326-336`：`aliases` 上限 256 且行过期时不清理，长时间运行后无法继续合并新行。
  - `crates/peer-security/src/noise/state.rs:26-72`：`CipherState` 每次加解密重复构造 `LessSafeKey` 并拷贝 `Vec`。
- **边界一致性与平台细节**：
  - `crates/peer-runtime/src/nearby/lan.rs:100` vs `crates/peer-runtime/src/transport/mobile.rs:85`：两处对 IPv4 `/31` 点对点地址与网络地址（host=0）的合法性判定不一致。
  - `crates/peer-runtime/src/transport.rs:1808-1827`：`private_directory` 在非 Unix 平台仅 `DirBuilder::create`，无 DACL 保护。
  - `crates/peer-ipc/src/lib.rs:193-195`：Unix Socket 先 `bind` 后 `chmod 0o600` 存在短暂权限竞态窗口。
  - `platform/linux/src/network.rs:385, 397`：`CStr::from_ptr(node.ifa_name)` 未先判空；`platform/linux/src/driver.rs:227, 526-564` 硬编码保护 `wlan0` 忽视 `wlp*`，且 `Lease::live()` 持锁发最长 5s `STATUS` 查询阻塞 `socket()`/`close()`。
  - `native/windows/peer_connection_windows.cpp:352, 950-955` & `platform/windows/src/ffi.rs:269-283`：`noexcept` 函数 `catch` 内堆分配 `std::string` 遇 OOM 会 `std::terminate`，且 `nl_last_error` 超 4096 字节返回负值时 Rust 侧丢失全部错误文本。
  - `platform/kindle/src/lipc.rs:52-66`（`Process::drop` 超时未 `wait()` 可留僵尸进程）、`power.rs:99-101, 185-186`（持锁同步调子进程）、`uplink.rs:179-195`（`OnceLock` 永久缓存瞬态心跳失败）、`group.sh:20-23`（硬编码 5.20.3 内核模块 `srcversion` 哈希，OTA 即失效）；`apps/peer-connectiond/src/kindle_lease.rs:189-232`（第 231 行重复调用 `lease.close()`，且心跳线程永久锁死 `stdin`）。

---

## 6. 分阶段整改路线图

### P0 — 立即修复（正确性、数据不丢失、防崩溃与安全基线）

1. **修复会话控制面与退出丢包**：合并 `Actor::pending_event` 消除 `Call`/`PipeOpen` 静默丢弃（`[P-01]`）；调整 `run_io` 退出顺序待 `write_frames` 排空并修正全句柄 drop 的 `CloseReason`（`[P-02]`）；解除 `Core::receive` 超额拒绝对 `controls` 队列的致命耦合（`[P-10]`）。
2. **修复 Continuity 切换保活**：`Synchronize` 失败时保留并恢复原有健康 `active` 路径（`[P-03]`）。
3. **修复跨平台高危安全与崩溃缺陷**：
   - Windows WFD `Global\` → `Local\` 互斥体（`[Q-04]`）；
   - `peer_connection_windows.cpp` 移除 `thread_local` 析构内 `CoUninitialize()`（`[Q-05]`）；
   - Android `AndroidRfcomm::is_bonded` 状态校验（`[Q-01]`）与 `prepareWireless` `Throwable` 捕获（`[Q-02]`）；
   - C ABI 新增 `pc_v5_runtime_shutdown` 防并发关闭 UAF（`[Q-03]`）；
   - `peer-proto` `Reassembler::push` 使用 `checked_add(1)` 防 `u16` 溢出（`[Q-11]`）；
   - `peer-connectiond` 启动单实例锁后清理遗留 `group.wifi`（`[Q-09]`）与 Kindle `p2p0` 崩溃清理（`[Q-06]`）。

### P1 — 短期治理（吞吐性能、抗 DoS、平台稳定性与绑定完善）

1. **优化 Continuity 与多路径性能/鲁棒性**：合并 8 KiB 分片刷新与 ACK 阈值（`[P-04]`）；并发化服务端 `Supervisor::replace` 并细化客户端 `redial` 错误分流（`[P-08]`）；对齐 QUIC/TCP Pipe ID 奇偶与错误码命名空间（`[P-09]`）。
2. **加固发现与本地 IPC 安全**：消除 BLE `poll_incoming` 15s 单点 DoS 阻塞（`[P-06]`）与 `NoiseResponder` 全局限流饿死（`[P-07]`）；将 Windows `peer-ipc` 的 `powershell.exe` 替换为原生 Win32 DACL + Named Pipe（`[P-14]`, `[Q-08]`）；缩小 `peer-connectiond` `mutations` 锁范围并隔离控制命令通道（`[Q-09]`）。
3. **修复原生驱动与绑定细节**：修复 Windows RFCOMM 取消竞态与 `Drop` RPC（`[Q-07]`）、`ble_central.cpp` 停机预算冲突与 `Journal` 目录安全校验（`[Q-12]`）、Kindle `start_scan` 失败清理（`[Q-14]`）、Android `NearbyRoute` 去除 250ms JNI 轮询与 BLE 控制器判空修复（`[Q-13]`）；修复 `connect_by_id` 超时清理竞态（`[Q-10]`）；为 C ABI 拆分 `InvitationIssuer` 解除 `accept`/`invite` 互锁（`[U-06]`）。

### P2 — 中期演进（API 统一、隐私强化与长期可演进性）

1. **以三端 Demo 迁移为验收标准重构 `PeerSdk`**：补齐选后动态路由授权回调、定向 BLE 邀请与 `Device` 认证就绪态/短码（`[U-01]`），解除 `Discovery<'_>` 对 `&mut PeerSdk` 的独占借用并引入 `DeviceId`（`[U-02]`, `[U-03]`），重整 `Error` 枚举（`#[non_exhaustive]` + `Cancelled` + 移除 `SharedDial` 泄漏，`[U-04]`），异步化 `connect_selected`（`[U-05]`）。
2. **统一 Android / C / Daemon 能力面**：合并 Android `open` 与 `openForHandoff`、提供 `Flow` 封装与全路径取消（`[U-07]`）；将 `PeerSdk` 接入 `peer-connectiond` 并补齐 C ABI 缺失能力（`[U-06]`, `[U-08]`）；沉淀标准化的上层消息/文件传输扩展组件（`[U-09]`）。
3. **协议下一版演进**：修复 D2/PCD6 公开 `PeerId` 长期可追踪隐私问题（`[P-05]`）；引入 IPv6 与 TLV/能力协商机制（`[P-12]`）；推进 `session.rs`/`transport.rs` 模块拆分与消除 `.lock().expect()`（`[Q-15]`, `[Q-16]`）。
