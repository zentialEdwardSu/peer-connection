# Peer Connection V5: Clean-Slate Rust Nightly 重构备忘录 (PM Memo)

> **PM**: Antigravity  
> **架构师 & 执行主管 (Architect / Lead)**: `gpt-6.2-astra` (Codex Session `01a25b3c-7a09-71f0-a9ab-7b440699a4d8`)  
> **执行工程师 (Implementer Subagent)**: `gpt-6.2-sol`（由 `gpt-6.2-astra` 在会话 `01a25b3c-7a09-71f0-a9ab-7b440699a4d8` 内以 subagent 拉起执行，PM 监督并独立验收）  
> **开发分支**: `feat/rs`（基于 `main` @ `e08d877` 切出）  
> **参考 RFC**: [peer-connection-rust-kindle-architecture.md](file:///D:/peer-connection/peer-connection-rust-kindle-architecture.md)  
> **核心策略**: **Clean-Slate V5 激进重构 · 不需要向后兼容**；非 Linux/Kindle 任务（WP0–WP4）已全部收官，现已接入 Kindle Scribe 实机（`192.168.124.20`，FW `5.20.3`），正式解除 Linux (Kindle) 挂起并推进 **WP5 → WP7**。  
> **工具链**: Rust nightly + Edition 2024 + Resolver 3（`rust-toolchain.toml` 锁定本机 `nightly` commit `3839a756d1176bb00e7013adf66e7319e3a2e0e4`；初始生产代码 `#![feature]` 白名单为空）  
> **最后更新**: 2026-12-10  

---

## 1. 进度看板 (Progress Tracker — 非 Linux/Kindle 全量重写)

| 阶段 | 工作包 | 负责人 | 状态 | 备注 / 产物 |
| :--- | :--- | :--- | :--- | :--- |
| P0 | 现有 Kotlin SDK 摸底 + 审阅 RFC + 与 Astra 定稿 Clean-Slate V5 | PM + Astra | ✅ Done | Thread `01a25b3c-7a09-71f0-a9ab-7b440699a4d8` 完成两轮评审 |
| **WP0** | **根级 Cargo Workspace + V5 首帧 (`Ping/Pong`) + 最小闭环** | Sol + PM | ✅ Done | `Cargo.toml`/`Cargo.lock`/`rust-toolchain.toml`/`.github/workflows/rust.yml`/`docs/protocol-v5.md`/`crates/peer-proto`/`crates/peer-core`；PM 复验 `fmt`/`clippy -D warnings`/`test` (10/10) 全绿 |
| **WP1** | **V5 完整协议、安全与安全 TCP 运行时 (`peer-proto` + `peer-core` + `peer-security` + `peer-runtime`)** | Astra → Sol(subagent) | ✅ **Done** | 16 种 V5 帧 + UDP 发现 + 单所有者 Sans-IO 会话 + RFC 9382 SPAKE2（全部 4 组附录 B 向量通过）+ RFC 7250 Ed25519 RPK mTLS（ALPN `peer-connection/5`、禁 resumption/0-RTT、正反持钥负向测试通过）+ 事务性 PinStore/立即撤销 + `ResumableFile` + 6 进程端到端测试；PM 复验 `fmt`/`clippy -D warnings`/`test` (41/41) 全绿 |
| **WP2** | **原生 Rust QUIC 多流引擎 (`crates/peer-quic` + `peer-runtime` QUIC 升级与多路径集成)** | Astra → Sol(subagent) | ✅ **Done** | `quinn 0.11.11` + 共享 Ed25519 RPK mTLS（ALPN `peer-connection/5`，禁 resumption/0-RTT）、外部绑定 `UdpSocket` 注入、Control/Pipe 原生流与有界准入、32B 随机 `attach_token` 原子消费、4×4MiB 并发慢读隔离、UDP 黑洞回退 TCP、三路径同步撤销；PM 复验 `fmt`/`clippy -D warnings`/`test` (53/53) + TCP-only (10/10) 全绿 |
| **WP3** | **平台抽象 + Windows & Android 适配器 + 窄 C ABI + 旧 Kotlin 树彻底清理** | Astra → Sol(subagent) | ✅ **Done** | `crates/peer-platform`（`forbid(unsafe_code)`）、`native/windows/`（MSVC 编译 + CTest 3/3）、`platform/windows/`（15/15，含真实 DLL/DPAPI/LUID 绑定）、`bindings/c/`（`pc_v5_*` 窄 C ABI + 真实 C 消费者 1/1）、`platform/android/` + `bindings/android/`（19/19 Kotlin 单测 + `-Xcheck:jni` + arm64-v8a/x86_64 双架构 Debug/Release AAR）；彻底删除旧 `transport-core`/`transport-android`/`transport-windows`/`compat`/旧根 Gradle；PM 复验 `fmt`/`clippy`/`test` (79/79) + `--no-default-features` (75/75) 全绿 |
| **WP4** | **本地 IPC、Daemon、CLI 与全量 V5 软件集成/故障注入测试** | Astra → Sol(subagent) + PM | ✅ **Done** | `crates/peer-ipc`（`forbid(unsafe_code)`，Windows `127.0.0.1` 私有文件随机 token + Unix 私有 UDS，7/7 单测）、`apps/peer-connectiond` + `apps/peerctl`（完整 `probe/status/discover/invite/pair/connect/direct/pipe/disconnect/unpair/diagnostics/shutdown` + 脱敏日志）、`tests/v5`（`peer-testkit` 5/5 并发/断链续传/零泄漏故障测试 + `processes.py` 双守护进程+`peerctl` 端到端验收）；PM 复验 `fmt`/`clippy`（默认与 `--no-default-features` 零警告）、`cargo test`（默认与 `--no-default-features` 共 80 个测试套件 / 194 次通过、0 失败）、QUIC 与 TCP-only 两套 `tests/v5/processes.py` 全绿 |
| **WP5** | **Linux & Kindle 平台适配 Crate + ARMv7 交叉编译管线 (`platform/linux` + `platform/kindle` + `peer-connectiond`/`peerctl` 集成)** | Astra → Sol(subagent) | ✅ **Done** | `platform/linux`（`BoundInterface`/`SO_BINDTODEVICE`/`wpa_ctrl`/崩溃恢复 journal，14 项 Linux 专项单测）、`platform/kindle`（LIPC `wifid`/`powerd`/`btfd`、`CLOCK_BOOTTIME` 电源守卫、`libace_bt` 探测）、`crates/peer-quic/src/plain_udp.rs`（Linux 4.9 单数据报 QUIC 路径）、`--profile kindle` 低内存配置；Windows (99/95) + WSL Linux (113/109) 双配置全绿零警告；Zig 0.15.2 编出静态 `armv7-unknown-linux-musleabihf`（QUIC: `peer-connectiond` 4.48 MB / `peerctl` 690 KB；TCP-only: 3.14 MB / 691 KB）并通过 QEMU Cortex-A7 双进程验收；PM 复验全绿且 4 份 ELF SHA-256 一致 |
| **WP6** | **Kindle Scribe 5.20.3 真机部署 + Windows↔KS 跨机端到端实测 + 无损 P2P/BLE 硬件探测** | PM (SSH) + Astra/Sol | ✅ **Done** | **全项真机通过！** Windows (`192.168.124.15`) ↔ KS 5.20.3 (`192.168.124.20`) 真实 5GHz Wi-Fi：UDP 发现、SPAKE2 配对 (2.37s)、重启后持久化 pin 重连 (620ms)、4×256KiB 并发 TCP/mTLS Pipe、Linux 4.9.77 `plain_udp` TCP→QUIC 升级 (587ms)、40×256KiB (20 MiB 双向) QUIC 校验全匹配、撤销拒连与优雅退出；**KS 真机空闲 RSS 3.48 MiB、40 路 QUIC 后峰值 RSS (`VmHWM`) 4.66 MiB、17 FD（零泄漏）**；无损探测确认 `wlan_drv_gen4m` 拒绝 `__p2pcl`/`__ap` (`-22 EINVAL`)；捕获 1 项真机路径问题：`/var/local` 属主为 `framework(9000)` 且无 sticky bit 导致默认 `KINDLE_STATE_DIR` 被 `validate_ancestors` 拒绝（转入 WP7 修正） |
| **WP7** | **WP6 真机问题修正 + Kindle 发布包 (`packaging/kindle/`) + `docs/kindle-wifi.md` 与最终收口** | Astra → Sol(subagent) + PM | ✅ **Done** | Kindle 默认状态目录迁至 `/pdata/peer-connection`（保留严格 `validate_ancestors` + `02775` 回归）、新增 `packaging/kindle/`（KPM 可逆安装/启停/状态/校验/卸载 `--purge` 脚本 + BusyBox 生命周期验收）与 `docs/kindle-wifi.md`；重编两套静态 ARMv7 ELF 与 `.kpkg` 包（QUIC 2.41 MB / TCP-only 1.82 MB）；Windows (99/95) + WSL Linux (116/112) 双配置门禁全绿；**PM 在 KS 5.20.3 真机实测 `verify.sh`（默认 `/pdata/peer-connection` 开箱启停/probe/status 全绿，RSS 3.48 MiB）及 `peer-service.sh uninstall --purge` 零残留清理通过** |

### 1.1 Kindle Scribe 真机只读探针实测基线（2026-12-10，`192.168.124.20`）
- **机型与固件**：`Hardware: Kindle Scribe`，固件 **`Kindle 5.20.3`**
- **内核与 CPU**：`Linux kindle 4.9.77-lab126 #1 SMP PREEMPT armv7l GNU/Linux`（**Linux 4.9.77**）；双核 ARMv7，支持 `neon`/`vfpv4`/`idiva`/`aes`/`pmull`/`sha1`/`sha2`/`crc32`
- **内存与存储**：`MemTotal 987.5 MiB`（`MemAvailable ~342 MiB`）；`/var/local` 为 ext4（`/dev/mmcblk0p9`，rw，847.7 MiB 可用，非 MTP `/mnt/us`），适合 `/var/local/peer-connection` (`0700`) 私有存储与 UDS IPC
- **ABI 与 libc**：`/lib/ld-linux-armhf.so.3`（ELF `EF_ARM_ABI_FLOAT_HARD`）+ **`glibc 2.35`** -> 确认 hard-float（`armv7-unknown-linux-musleabihf` 静态 ELF 或 `armv7-unknown-linux-gnueabihf` 限 `GLIBC <= 2.35`）
- **网络与 SSH 红线**：`SSH` 运行在 **`wlan0`**（`192.168.124.20/24`，5GHz 信道 44，`iptables INPUT policy ACCEPT`）；**自动化测试严禁断开 `wlan0`**
- **无线驱动与 P2P**：MediaTek CONNAC `wlan_drv_gen4m`；`iw list` 明确声明支持 `managed / AP / P2P-client / P2P-GO` 且并发组合 `#{ managed } <= 3, #{ P2P-client, P2P-GO } <= 1, total <= 3, #channels <= 2`；原厂 `wpa_supplicant v2.11`（`/var/run/wpa_supplicant/wlan0`）**未编入** `p2p_find`/`p2p_group_add`；LIPC `com.lab126.wifid` 可用
- **电源管理**：`powerd -f` + LIPC `com.lab126.powerd`（`state`/`status`/`deferSuspend`/`abortSuspend`/`preventScreenSaver` + `lipc-wait-event -m com.lab126.powerd`）
- **蓝牙栈**：Amazon `ace_bt` + `btmanagerd`（非 BlueZ），`/usr/lib/libace_bt.so.1.0` 导出 `aceBt_bleRegisterGattClient`/`aceBt_bleConnect`/`aceBt_bleReadDescriptor`/`aceBt_bleWriteDescriptor` 等符号 + LIPC `com.lab126.btfd`

---

## 2. Clean-Slate V5 架构总览（非 Linux/Kindle 交付边界）

### 2.1 根目录 Cargo Workspace 布局（`feat/rs`）
```text
D:\peer-connection\ (branch: feat/rs)
├── Cargo.toml                        # edition = "2024", resolver = "3"
├── Cargo.lock
├── rust-toolchain.toml               # 锁定本机已验证 nightly
├── .github/workflows/rust.yml
├── docs/
│   └── protocol-v5.md                # V5 完整协议规范与十六进制向量
├── crates/
│   ├── peer-proto/                   # [WP0/WP1] V5 全量同步帧编解码与增量解析 (#![forbid(unsafe_code)])
│   ├── peer-core/                    # [WP0/WP1] 确定性单所有者会话状态机：Call/Notify/Pipe/配额/路由/升级/断点续传 (#![forbid(unsafe_code)])
│   ├── peer-security/                # [WP1] RFC 9382 SPAKE2 (P-256)、Ed25519 身份、pin 存储与撤销、TCP/QUIC 共享 rustls mTLS 验证器
│   ├── peer-runtime/                 # [WP1] 公开 Rust SDK、Tokio TCP/mTLS、UDP 发现、多链路调度与有界 I/O
│   ├── peer-quic/                    # [WP2] Quinn + rustls 原生多流、Control/Pipe bidi、一次性 attach_token、流控与回退
│   ├── peer-platform/                # [WP3] 正交 Medium×Carrier×Role 平台 traits、WirelessDriver/Lease/Attempt、PairingStore
│   └── peer-ipc/                     # [WP4] 独立版本化本地认证 IPC 协议（支持 Windows named pipe/loopback token + Unix domain socket）
├── platform/
│   ├── windows/                      # [WP3] 消费 native/windows DLL (pt_wfd_* & nl_*) 的 Rust 适配器（独立事件泵、WFD/AP/STA/GC、BLE、DPAPI、恢复）
│   ├── android/                      # [WP3] Rust JNI 桥接（借用 buffer / owned FD / android_setsocknetwork / 无线与 BLE 回调）
│   └── (linux / kindle)              # [⏸ Suspended] 仅保留架构预留，待有实机后实施
├── native/windows/                   # [WP3] 搬迁自 transport-windows/src/main/cpp (pt_wfd.*, notelink_windows.*, CMake, CTest)
├── bindings/
│   ├── c/                            # [WP3] 稳定窄 C ABI (cdylib + peer_connection.h + C consumer 测试)
│   └── android/                      # [WP3] 全新精简 Android Gradle/AAR（仅保留 WifiP2pManager GO/清理、Specifier、GATT、ScanGate、Keystore、权限与薄 JNI）
├── apps/
│   ├── peer-connectiond/             # [WP4] 本地 daemon
│   └── peerctl/                      # [WP4] 命令行客户端与诊断工具
└── tests/v5/                         # [WP4] 独立双进程、QUIC、大文件断点续传、故障注入与安全负向测试
```

### 2.2 关键安全与协议铁律（所有 WP 必须遵守）
1. **RFC 9382 SPAKE2（P-256 / SHA-256 / HKDF / HMAC）**：确认上下文绑定 V5 版本 + suite + 双方随机数 + 双方 SPKI 摘要；key confirmation 后立即以临时 pending pin 完成一次 mTLS 证明持有私钥，再原子提交配对记录；短码与 PAKE 输出永不作为长期共享密钥保存；须通过 RFC 9382 附录 B 向量与负向测试。
2. **Ed25519 身份 + 统一 TLS 1.3 mTLS**：`PeerId = SHA-256(DER SPKI)`；TCP (`rustls`) 与 QUIC (`quinn + rustls`) 共用同一验证器与 ALPN `peer-connection/5`，**禁用 TLS resumption、0-RTT 与 early data**；连指定对端 A 时已配对的 B 证书必须被拒；**必测“复制正确公钥 + 持有错误私钥”失败**；在线撤销配对立即终止相关会话。
3. **无第二层业务 AEAD**：直接依托 TLS 1.3 / QUIC 安全通道，不再派生每流加密密钥或第二套 AEAD nonce；文件恢复用 `TransferId` + 已校验 offset + checkpoint + SHA-256，任意命令不自动重放。
4. **QUIC 极简设计**：删除旧 40B QUIC port shim、`submitPipeAccept`、每次升级私有 CA 及六段 attach 证明；未授权 Pipe 数据绝不进入业务 handler；多路径附加使用旧认证路径签发的一次性随机 `attach_token`（绑定 `session_id`、预期 `PeerId`、carrier、generation、短 TTL）并在新路径 mTLS 后原子消费。
5. **代码质量与安全红线**：`peer-proto`、`peer-core` 强制 `#![forbid(unsafe_code)]`；FFI 严禁 panic 穿越；每个 WP 完成必须通过 `cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets --locked -- -D warnings`、`cargo test --workspace --locked`。

---

## 3. 架构决策日志 (ADR)

| ID | 决策项 | 状态 | 结论 |
| :--- | :--- | :--- | :--- |
| ADR-V5-01 | 兼容策略与分支 | ✅ Accepted | `feat/rs` 根级 Cargo workspace Clean-Slate V5 重构；不兼容 V4/旧 Kotlin ABI/旧配对库 |
| ADR-V5-02 | 首次配对协议 | ✅ Accepted | RFC 9382 SPAKE2 (P-256/SHA-256/HKDF/HMAC) + 临时 pending pin mTLS 证持钥 + 原子提交 |
| ADR-V5-03 | 身份与传输加密 | ✅ Accepted | Ed25519 身份 (`PeerId = SHA-256(DER SPKI)`) + 统一 TLS 1.3 mTLS (ALPN `peer-connection/5`，禁 resumption/0-RTT) |
| ADR-V5-04 | QUIC 简化与附着 | ✅ Accepted | 原生 `quinn` 直连 `peer-core`；删除旧 40B port shim/`submitPipeAccept`/私有 CA；使用一次性 `attach_token` |
| ADR-V5-05 | Sans-IO 与安全性 | ✅ Accepted | `peer-proto` / `peer-core` 强制 `#![forbid(unsafe_code)]`，单所有者事件+虚拟时钟；`peer-runtime` 跑 Tokio |
| ADR-V5-06 | Rust Nightly 纪律 | ✅ Accepted | `edition = "2024"`, `resolver = "3"`, 初始生产 `#![feature]` 为空 |
| ADR-V5-07 | 宿主 FFI 与双端策略 | ✅ Accepted | 窄 C ABI + 薄 JNI；Windows 复用 `native/windows/` 内部 `pt_wfd_*`/`nl_*` DLL 与 CTest；Android 精简 Kotlin 无线/GATT/Keystore 胶水 |
| ADR-V5-08 | Linux (Kindle) 适配范围与 ABI | ✅ Active (KS 5.20.3) | 已采集 KS 实机探针：Linux 4.9.77、armv7l hard-float (`ld-linux-armhf.so.3`)、glibc 2.35、`/var/local` ext4、CONNAC `wlan_drv_gen4m`、LIPC `wifid`/`powerd`/`btfd`、`libace_bt.so.1.0`；推进 WP5→WP7 |
| ADR-V5-09 | 协作编排方式 | ✅ Accepted | PM 仅通过 `codex queue --thread 01a25b3c-7a09-71f0-a9ab-7b440699a4d8` 与 `gpt-6.2-astra` 协作，由 `gpt-6.2-astra` 在该会话内以 subagent 拉起 `gpt-6.2-sol` 执行并评审 |

---

## 4. 里程碑执行日志 (Execution Log)

- **2026-12-10 · WP0 Signed Off**：分支 `feat/rs` 创建完毕；根级 Cargo workspace、`docs/protocol-v5.md`、`crates/peer-proto`、`crates/peer-core`、loopback 集成测试与 `.github/workflows/rust.yml` 全部落地并通过 PM 独立验证（`fmt`、`clippy -D warnings`、`test` 10/10 绿）。
- **2026-12-10 · 范围调整**：按用户指示挂起全部 Linux (Kindle) 专属适配任务；后续 WP1–WP4 全部经 `codex queue` 通知 `gpt-6.2-astra`，由 Astra 在会话内拉起 `gpt-6.2-sol` subagent 实施并评审，PM 逐包独立验收直至全部非 Linux (Kindle) 任务完成。
- **2026-12-10 · WP1 Signed Off**：Astra 编排 3 个 `gpt-6.2-sol` subagent 完成 `peer-proto`、`peer-core`、`peer-security`、`peer-runtime` 并修复 3 项评审发现（FIN 后额度回收、邀请关闭与提交裁决、撤销后拦截已排队事件/数据）；PM 独立复验 `fmt`/`clippy -D warnings`/`test --locked`（41/41 通过，含 RFC 9382 附录 B 4 组向量与 6 进程端到端测试），备注：Pakery 上游未做独立安全审计需在生产发布评估保留。现启动 **WP2**。
- **2026-12-10 · WP2 Signed Off**：Astra 编排 3 个 `gpt-6.2-sol` subagent 完成 `crates/peer-quic`、`peer-proto/src/quic.rs` 与 `peer-runtime` 多路径升级集成（临界区原子化令牌消费与挂载预留，4×4MiB 慢读反压、并发双兑换、跨 PeerId 令牌拒绝、真实 UDP 黑洞回退 TCP、三路径同步撤销）；PM 独立复验 `fmt`/`clippy -D warnings`/`test --locked`（53/53 通过）及 `--no-default-features`（10/10 通过）。现启动 **WP3**。
- **2026-12-10 · WP3 Signed Off**：Astra 编排 3 个 `gpt-6.2-sol` subagent 完成 `crates/peer-platform`、`native/windows/`、`platform/windows/`、`bindings/c/`、`platform/android/`、`bindings/android/` 并彻底清理旧 Kotlin 树；修复了 Windows BLE 专用写入线程、租约独立于 driver 存活、Android 迟到回调清槽及关闭 Pipe 唤醒并发送 RESET 等关键问题；验证涵盖 MSVC CTest (3/3)、真实 C 消费者链接 DLL (1/1)、Android Kotlin 单测 (19/19)、`-Xcheck:jni` 与双架构 Release/Debug AAR 打包；PM 独立复验 `fmt`/`clippy -D warnings`/`test --locked`（79/79 通过）及 `--no-default-features`（75/75 通过）。现启动最后一个非 Linux/Kindle 工作包 **WP4**。
- **2026-12-10 · WP4 Signed Off（全部非 Linux/Kindle 重写任务收官）**：Astra 编排 3 个 `gpt-6.2-sol` subagent 完成 `crates/peer-ipc`、`apps/peer-connectiond`、`apps/peerctl`、`tests/v5`（`peer-testkit` + `processes.py`）及 CI 扩展（收尾审查末尾 Codex 触发 ChatGPT 用量上限 `usage_limit_exceeded`）。PM 接手完成收尾文档/忽略规则整理（`README.md`、`.gitignore`）并全量独立复验：`cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets --locked -- -D warnings`（默认与 `--no-default-features` 均零警告）、`cargo test --workspace --locked`（默认与 `--no-default-features` 零失败）、以及 QUIC 与 `--tcp-only` 两套双 `peer-connectiond` + `peerctl` 真进程端到端验收全部通过；`peer-proto`/`peer-core`/`peer-platform`/`peer-ipc` 均维持 `#![forbid(unsafe_code)]`。当前仅剩 **Linux (Kindle) 专属适配任务**按计划挂起待实机到位后恢复。
- **2026-12-10 · WP5 Signed Off（Linux & Kindle 适配与 ARMv7 交叉构建）**：接入 Kindle Scribe 5.20.3 真机完成只读硬件探针后解除挂起；Astra 编排 3 个 `gpt-6.2-sol` subagent 完成 `platform/linux`、`platform/kindle`、`plain_udp.rs` 旧内核 QUIC 路径、`--profile kindle` 低内存配置与 `scripts/build-kindle.sh`；Windows (99/95)、WSL Linux (113/109) 与 QEMU Cortex-A7 双进程验收全绿，PM 复验主机门禁与 4 份静态 ARMv7 ELF SHA-256 一致。现由 PM 部署至 KS 5.20.3 真机执行 **WP6**。
- **2026-12-10 · WP6 Signed Off（KS 5.20.3 真机跨机实测全通过）**：PM 将静态 ARMv7 QUIC ELF 部署至真机 `192.168.124.20`，在真实 5GHz Wi-Fi 上完整跑通 Windows (`192.168.124.15`) ↔ Kindle Scribe 5.20.3 跨机联调：UDP 发现、SPAKE2 配对、重启互认 (620ms)、4×256KiB 并发 TCP/mTLS Pipe、Linux 4.9.77 `plain_udp` QUIC 升级 (587ms)、40×256KiB (20 MiB 双向) QUIC 校验全匹配、脱敏日志、撤销断连与优雅退出；实测 KS 空闲 RSS 3.48 MiB、压测峰值 RSS (`VmHWM`) 4.66 MiB、6 线程、17 FD（零泄漏，`screen_saver_inhibited=false`）。无损探测确认 `wlan_drv_gen4m` 拒绝 `iw interface add __p2pcl/__ap` (`-22 EINVAL`)。捕获真机默认目录问题：`/var/local` 属 `framework:javauser (02775)` 触发 `peer-ipc` `validate_ancestors` 拒绝（`/pdata` 为 `root:root 0755 ext3 rw` 168 MiB 可用）。现启动收官包 **WP7**。
- **2026-12-10 · WP7 Signed Off（全项目 WP0–WP7 圆满收官）**：Astra 编排 3 个 `gpt-6.2-sol` subagent 完成默认目录迁至 `/pdata/peer-connection`、`packaging/kindle/` 可逆 KPM 安装包、`docs/kindle-wifi.md` 实测能力矩阵及两套静态 ARMv7 `.kpkg` 重建；Windows (99/95) 与 WSL Linux (116/112) 全仓门禁及 BusyBox 生命周期测试全绿；PM 在 KS 5.20.3 真机（`192.168.124.20`）实际解包执行 `sh ./verify.sh`（默认 `--profile kindle` 零覆盖开箱启停与 `probe`/`status` 全绿，空闲 RSS 3.48 MiB）并执行 `peer-service.sh uninstall --purge` 确认 `/pdata` 零残留清理。全部跨平台（Windows / Android / Linux-Kindle）Clean-Slate V5 Rust Nightly 重写任务完结。
- **2026-12-10 · 广义 P2P + `PreserveUplink` 架构攻坚定稿（WP8–WP10 规划）**：针对“不在同网的高速通信且不影响设备本身联网状态”，PM 补充采集 KS `/dev/wmtWifi` 与 `iw list` 只读参数并拉起 `gpt-6.2-astra` 完成全栈架构评审。确立 **先沿现有上联交付跨网直连（IPv6 + 共口 QUIC UDP 打洞 + 端到端加密盲中继兜底），再逐机型开放近距并发无线** 的总体路线，并定义 `PreserveUplink` 硬准入守卫、逻辑会话与单路径解耦（控制权交接 + 停 Relay 不断连验收）、共口 `UdpPort`（STUN/打洞/Quinn 含 `plain_udp` 共用同一 NAT 映射）及 WP8–WP10 路线图（待用户确认启动）。

---

## 5. 下一阶段规划：广义 P2P 与 `PreserveUplink`（WP8–WP10，待启动）

### 5.1 核心产品原则与三条源码架构修正
- **总体策略**：优先交付**“沿现有上联跨网直连（IPv6 直连 + 共口 IPv4 UDP 打洞），失败走端到端加密盲中继（UDP / TCP-TLS）”**——立即覆盖 Windows、Android 与 Kindle Scribe 5.20.3 且 100% 不动系统网络配置；再按实测白名单逐机型开放近距并发无线（Windows 双口 / 经验证 WFD、Android 蜂窝+GO/Specifier/Aware、KS 已有 USB-net）。
- **`PreserveUplink` 硬准入不变量**：操作前建默认路由/关联/VPN/DNS 快照 → `authorize_side_effect()` 副作用前复检 → 数据面严格逐 socket 绑定（禁止改默认路由/DNS、`bindProcessToNetwork`、自动开 ICS/热点、碰防火墙或替用户切回原 SSID）；未知影响一律 `UnknownImpact` 拒绝，事后重连原 SSID 仍算保网失败。
- **针对当前 `5868fdc` 的 3 项必须改造**：
  1. **长寿命共口 `UdpPort`**：取代当前 `Upgrade::Grant` 仅传端口且客户端新开 UDP socket 的做法；按 `(租约, 源地址, 地址族, generation)` 唯一 reader 复用同一 OS UDP socket 执行 STUN 反射、带短期凭据的双向打洞与 Quinn QUIC（`grease_quic_bit(false)`，RFC 9443 分流，兼容 KS `PlainUdp` 1232B 单报文）。
  2. **逻辑 `ConnectedPeer` 与控制权交接 (`control_epoch`)**：取代当前附着 QUIC 仍把 Control 留在原 TCP 的架构，通过 `path-v1`（经可拒绝的保留 `PipeOpen` 服务名协商，不破坏旧 V5 帧规则）完成 `PathOffer` → 新路径 mTLS + `attach_token` 原子消费 → `PathReady` → 幂等 `Commit(epoch)`/`Ack` 交接控制权；**硬门禁：直连晋升后关掉整台 Relay，既有直连 Pipe 与新发起的 Call/Pipe 仍须全部成功**。
  3. **多出口显式绑定**：首版不依赖 Quinn `server.migration`，通过新 QUIC 连接 + 显式控制交接切换路径；KS 绑定具体源地址与接口以弥补 `PlainUdp` 的 `dst_ip=None`。

### 5.2 跨平台近距保联网准入摘要
- **Windows**：有线主网 + 空闲独立 Wi-Fi 为首选并发组合（`GetBestRoute2` + LUID 绑定）；单 Wi-Fi `StartAp`/`JoinGc` 仅对按网卡/驱动/系统/信道验证的白名单开放（Mobile Hotspot 占用时跳过）；单 Wi-Fi `JoinSta` 在 `PreserveUplink` 下**硬拒绝**且禁止静默降级。
- **Android**：蜂窝主网 + `WifiP2pManager` GO / API 29+ `WifiNetworkSpecifier`（无 `NET_CAPABILITY_INTERNET`，仅对 peer FD 绑定）；STA+STA 查 API 31+ 并发能力，STA+P2P 须按机型实测；API 29+ Wi-Fi Aware (NAN) 面向已验证的双 Android 组合。
- **Kindle Scribe 5.20.3**：保 `wlan0` 走 IPv6/UDP 打洞或加密 Relay；只读识别已有 USB-net 作近距高速路径（绝不改 gadget/MTP/ICS/默认路由）；本固件默认禁用创建第二无线角色（绝不写 `/dev/wmtWifi` 或替换 `wpa_supplicant`）。

### 5.3 工作包拆解（WP8–WP10）

| 阶段 | 工作包 | 核心交付 | PM 独立验收门禁 |
| :--- | :--- | :--- | :--- |
| **WP8** | **Path Engine + `PreserveUplink` 守卫 + 共口 `UdpPort`** | `peer-core` 单所有者路径状态机、`peer-platform` 受保护上联快照与影响模型、`peer-runtime` 逻辑会话与单路径解耦、`peer-quic`（含 `plain_udp`）RFC 9443 共口收发 | 虚拟时钟全状态覆盖；抓包与 socket 身份证明 **STUN 反射端口 == Quinn 运行端口**（普通与 `plain_udp` 均过）；拒绝受保护单 STA 时副作用计数为 **0**；WP7 全量回归绿 |
| **WP9** | **跨网会合、打洞、`apps/peer-relay` 盲中继与控制权交接** | 可自托管 `apps/peer-relay`（短时会合 + STUN 反射 + UDP TURN 风格/TCP-TLS 443 双盲中继）、内层异地配对、`path-v1` 候选竞速（IPv6→200ms IPv4 打洞→500–800ms Relay 预热）与 `Commit(epoch)` 控制权交接 | 离线 Linux netns 双 NAT 夹具（双反射器核实端点相关 NAT、IPv6 黑洞、封 UDP 等）；**直连后关掉整台 Relay，已有直连 Pipe 与新 Call/Pipe 均成功**；TCP-only 封 UDP 全通；全安全与抗放大负例通过 |
| **WP10** | **平台并发白名单、100 次保网压测与 KS 真机验收** | Windows 双口/WFD 细分准入、Android 蜂窝+局域 Wi-Fi/STA 并发/Aware、KS `wlan0` 跨网 + 已有 USB-net；重建两套 ARMv7 ELF 与 `.kpkg` | 100 次循环 0 次断联/路由漂移/SSH 重置（双长连接监测）；60s×5 对照吞吐 ≥ 直连中位数 85% 且大流量离开 Relay；KS 维持 24/64 MiB RSS 门禁与 `/pdata` 真机复验 |
