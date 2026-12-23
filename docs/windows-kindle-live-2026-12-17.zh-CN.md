# Windows 与 Kindle 实机验收记录

2026 年 12 月 17 日，基于 `b915c71` 和当日工作区未提交的 SDK 修改。Windows 使用本机 WLAN、蓝牙适配器和当前 MSVC Release DLL。Kindle Scribe 运行 5.20.3、Linux 4.9.77-lab126 armv7l。守护进程和 SDK 通过两台设备的实际网卡通信。SSH 仅用于投放、控制和校验。

Windows Console 使用伪终端，Kindle 客户端经 FD 3 的 SOCK_SEQPACKET 接口驱动。Kindle Demo 构建副本仅调整程序和数据目录，分离测试身份、收件箱和 BLE 助手。没有更新已安装的应用或读写用户配对库。每个 ARM 程序传输后均比对 SHA-256。此方式不覆盖 GTK 触屏操作和安装升级流程。

## 需要关注的结果

| 项目 | 结论 | 证据 |
|---|---|---|
| Windows 默认 UDP 发现 | 未通过 | 使用真实 WLAN 启动仅 UDP 的 `PeerSdk`，默认端口 44195 两次返回 10048。独立 Winsock 绑定也失败。另一个测试端口 45429 同样失败。未确认占用原因。 |
| 指定 UDP 目标 | 通过 | 双端通过 `with_udp_discovery_target` 指向对端 WLAN 地址和端口 28251，首次配对、并发轮询中选择、过期 DeviceId 拒绝和重连成功。只验证了定向探测。 |
| 新版 SDK 的 Wi-Fi Direct | 有条件通过 | 在 20 秒建连预算下两次超时，其中一次接近截止时间才观察到 p2p0 获得 IPv4。将测试预算改为 60 秒后，双方以 QUIC、DirectWifi、5745 MHz 完成收发。60 秒是预算上限。没有修改防火墙，尚不能断言超时的唯一原因。 |
| Windows 入站路径 | 有环境差异 | 临时目录中的守护进程可以向 Kindle 探测，但反向探测和配对失败。该路径有入站阻止规则。按仓库标准路径运行本次构建的守护进程后双向通过。 |
| Kindle 路径保护 | 通过 | 固件的 /tmp 是符号链接。经此路径打开 IPC 状态或保存 PDF 会触发保护。状态目录改用 /var/run 下的独立私有目录，收件箱使用 /var/tmp 的实际路径后均通过。未放宽权限检查。 |

## 两端功能

| 功能 | 现场观察 |
|---|---|
| 发现与首配 | 两端守护进程相互发现。无效尾随分隔符输出被拒绝，之前的一次性邀请仍能配对。未认证的 Windows 命名管道请求被拒绝。 |
| 会话与信任 | 4 个并发连接请求合并成一个 QUIC 会话。直接 QUIC 通道、4 条并发双向二进制回显、未知服务拒绝后再次使用成功。双方重启保留身份，禁用一端 QUIC 后回退 TCP，反向重连、撤销、断链和拒绝再次连接通过。 |
| 新版 PeerSdk | UDP 首配为 TCP。D2 广播由 Kindle 识别为已配对 Windows 设备，附短码和信号强度，停止发现时等待者返回。BLE 与 UDP 双源启用后免码连接 QUIC。验证通知、RPC、196608 字节管道、flush、双向 FIN、会话关闭和双方 revoke。 |
| Wi-Fi Direct 授权 | Kindle 以 Central 拒绝授权后返回 Cancelled，旧 ID 无法重试。允许时 Kindle 为 Central、Windows 为 Peripheral，回调等待 350 ms 后仍按该角色建组。未注入第三条竞争入站链路。 |
| Demo LAN | BLE 选机、首次输入短码、TCP 双向文本、免码 QUIC 重连、PDF 双向传输和接收回执通过。发送端与接收文件内容一致。Kindle 配对列表、重命名和忘记测试设备通过。 |
| Demo Wi-Fi Direct | 两次连接分别观察到 QUIC 和 TCP。Windows 建组，Kindle 的 wlan0 保持 5220 MHz、p2p0 为 5745 MHz。双向文本、拒收后继续使用、发送端取消后继续使用和再次传输 PDF 通过。组活动期间再次预检被拒绝。断开后 p2p0 和租约消失，原 WLAN 接口索引和默认路由与测试前一致。 |
| Windows 无线生命周期 | 跨线程启动和关闭 GATT 广播与扫描、显式 shutdown、重新初始化共 3 轮。同一 RFCOMM UUID 连续注册和注销 10 轮，活动时重复注册被拒绝，取消等待后可重开。Kindle 不提供可测的 Classic RFCOMM 对端。 |
| Kindle 恢复 | 目标机的 /bin/sh、stat、flock 可用。在独立租约目录用固件原生命令核验中断的首次写入、活跃 PID、锁竞争和 PID 复用。creating 用例无实际遗留接口。未在驱动创建接口期间强杀真机。 |

## 局域网传输抽测

运行仓库的 [direct_one](../tests/v5/examples/direct_one/main.rs)。Windows 为 Release，Kindle 为 ARMv7 Release 紧凑配置。每组 4 MiB，每条管道的 SHA-256 和 FIN 均验证通过。以下为接收端单次记录，不代表长期吞吐或 Wi-Fi Direct 性能。

| 发送方向 | 载体 | 管道数 | 接收速率 MiB/s |
|---|---|---:|---:|
| Windows → Kindle | QUIC | 1 | 19.745 |
| Kindle → Windows | QUIC | 4 | 17.761 |
| Windows → Kindle | TCP | 4 | 18.685 |
| Kindle → Windows | TCP | 1 | 13.661 |

Demo 文件使用 [320 字节 PDF](../demo/protocol/book-v1/pdf.bin)，SHA-256 为 `1d26adc73e33aabee473c5aed1ee70c2e4764dbca097c164484fa7fe2034c7de`。

### 后续单管道 QUIC 大文件测试

| 方向 | 数据量 | 接收耗时 | 速率 MiB/s | 结果 |
|---|---:|---:|---:|---|
| Windows → Kindle | 8 MiB | 11.99 秒 | 0.667 | 通过 |
| Kindle → Windows | 100 MiB | 6.45 秒 | 15.510 | 通过 |
| Windows → Kindle | 100 MiB | 超过 75 秒 | 未完成 | 外层测试超时 |
| Windows → Kindle | 100 MiB | 162.19 秒 | 0.617 | 单独复测，SHA-256 和 FIN 通过 |

后两次成功的 100 MiB 传输相差约 25 倍。Windows 向 Kindle 发送时速率也明显低于较早的 4 MiB 样本。首次超时期间另有 SSH 上传，单独复测仍然慢。两次传输的时间与链路状态不同，尚不能把降速归因于 SDK、无线驱动或省电策略。需要在相同条件下交替测试 TCP 和 QUIC，记录丢包、RTT 和拥塞窗口。

同日后续完成了[两轮 Wi-Fi Direct 建组、并发及释放对照](wlan-control-2026-12-17.zh-CN.md)。本轮建组前，裸 TCP 已复现原 WLAN 下行慢。并发时双向进一步降速，释放后回到建组前的慢速水平。

## 设备本机回归

* Windows 运行了 `peer-ipc`、`peer-runtime`、`peer-platform-windows` 和 `peer-connectiond` 测试，未出现失败。C 消费端 1/1、原生 CTest 6/6 通过。包含测试替身和本机回环用例，不能据此认定硬件异常注入全部通过。
* Kindle 上直接运行 ARMv7 Release 测试程序。SSH 默认 `umask 0002` 创建的测试目录对组可写，IPC 的 9 个用例均触发权限拒绝。仅在测试子进程设 `umask 077` 后两次 9/9 通过，覆盖过载响应、管理保留槽、角色鉴权和私有文件。守护进程的真实双机验收另行通过。
* Kindle 运行时原始测试 **81/82**。唯一失败项为 [cold_quic_verifies_eight_mib_and_warm_quic_reuses_session_for_one_hundred_mib](../crates/peer-runtime/src/bootstrap/production/tests.rs)。原测试单独重跑也超时。它在同一台设备上运行通信双方，使用测试无线驱动。
* 在独立测试副本中加入分段计时。原预算 12 秒时冷启动 8 MiB 耗时 1.826 秒，复用会话 100 MiB 超时。仅把该副本预算放宽到 60 秒后，两个阶段分别耗时 1.957 秒和 14.770 秒，校验通过。仓库中的测试和产品超时均保持不变。

## 验收边界

Windows 移动热点仅核对了初始状态，关闭且未由测试进程持有。未开启共享网络。未验证 Windows 作为传统 STA 切换路由及重试、两个 Classic 蓝牙对端之间的 RFCOMM 数据传输、真实链路中断时的跨载体迁移、断电恢复、Android 绑定和原报告中仍属后续设计的协议能力。

已清理 Kindle 的测试程序、文件及两端临时身份，关闭 SSH 复用会话。Windows 下载目录中的测试 PDF 核对后移入本地测试目录，原 Demo 暂存目录已还原。没有手工增删 Windows 防火墙规则。系统为临时测试程序显示了入站阻止规则，后续直连成功时也未手动放行。
