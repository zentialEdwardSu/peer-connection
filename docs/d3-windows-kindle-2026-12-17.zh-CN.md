# Windows 与 Kindle 的 D3 蓝牙协商实测

2026-12-17，Windows Realtek 8922AE 与 Kindle Scribe 5.20.3。此前的[定频对照](wlan-channel-2026-12-17.zh-CN.md)由测试脚本传递频率。本轮在两端 Demo 中通过 BLE 完成频率交换。

## 协商结果

Kindle 选择 Windows 的 D3 广播后，在 GATT 请求中上报原 WLAN 的 **5220 MHz（信道 44）**。Windows 在用户确认前显示此提示。此时对端还未通过身份认证，提示不授予建组或入组权限。Windows 的组主信道由系统选择，本轮各次均为 **5745 MHz（信道 149）**。认证后，Windows 在加密的 BLE 报价中给出实测组频率、端点及凭据。Kindle 按报价入组，系统接口也显示 5745 MHz。

两端能交换频率，实际仍是跨信道并发。Kindle 在本次路径中是客户端，只能定向搜索已经建立的组。本轮没有测吞吐，也无法据此断言下行速率已改善。

| 实机步骤 | 观察结果 |
|---|---|
| 首次配对 | 使用六位配对码，Wi-Fi Direct 上建立 TCP，双向文字成功。Windows 发往 Kindle 的 320 字节样例 PDF 已保存，大小与 SHA-256 校验通过 |
| 已配对重连 | Kindle 自行选择已配对的 Windows 行，Windows 确认连接，免输码建立 QUIC，双向文字成功 |
| 原 WLAN 短断 | 两轮均在 QUIC 双向消息成功后短暂断开 Kindle 的 wlan0。原 WLAN 重新关联，直连组和租约释放，原会话结束 |
| 修复后断线处理 | 接口及租约均已消失时，代理上报网络丢失并回到空闲，能继续读取已配对列表。若清理无法确认，仍报告失败 |
| 恢复后再次连接 | 21:45:26 启动，21:45:34 建立免码 QUIC 并完成双向消息，21:45:37 正常断开、读取配对列表并退出 |

## 断线时间与恢复

第二轮在 Kindle 本机预置独立重连保护。21:42:22 发起断开，`iw event -t` 记录的断开与重新关联相隔约 425 毫秒，连续四次载波采样为 0，随后恢复为 1。该间隔仅表示无线关联时间。21:42:27 已确认原接入点、频率和 IPv4 地址恢复，21:42:31 确认直连接口及租约消失，21:42:53 收到网络错误、空闲事件和配对列表。应用回到空闲约需 31 秒，重新建立会话仍需发起连接。

测试结束时原 WLAN 状态为 `COMPLETED`，频率 5220 MHz，默认路由经 wlan0，省电开启。已清除两端临时配对数据和 Kindle 测试目录，未覆盖已安装应用。

## 测试边界与复现

- Windows 使用真实控制台程序和配套 DLL，P2P 默认 D3。Kindle 使用同一份代理代码和 BLE 助手，测试版将文档、状态和助手路径指向独立目录，通过文件描述符 3 驱动界面协议。未实机点击 GTK 界面。
- SSH 用于部署、启动、模拟交互和读取日志。首次测试代输 Windows 生成的配对码。免码复测由 Kindle 本机脚本选择设备。SSH 未向任一端提供建组或入组所用的频率、组地址、SSID 或组密码。
- 正常使用时，Windows 运行 `peer-demo devices` 查看网卡，再执行 `peer-demo connect --network p2p --adapter <GUID> --allow-uplink-change false`。Kindle 选择 P2P 和对应的 Windows 设备，在 Windows 确认请求，首次按提示配对。老版本客户端可在 Windows 指定 `--discovery d1`。
- [协议与选频规则](multi-medium.md#optional-ble-channel-planning)包含请求格式和组主能力限制。SDK、Windows Demo、Kindle 平台与代理测试及原生助手测试通过。正式路径的 Kindle 包另做了隔离安装与卸载验证。
