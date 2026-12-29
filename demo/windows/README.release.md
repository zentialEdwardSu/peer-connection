# Mercury 1.0.0 — Windows x64

支持 Windows 10/11 x64。解压后双击 Mercury.exe 即可打开。三个二进制文件需要保留在同一个文件夹。

在解压目录打开 PowerShell，运行以下命令即可为当前用户安装开始菜单快捷方式。

    powershell -NoProfile -ExecutionPolicy Bypass -File .\Install.ps1

安装目录为 %LOCALAPPDATA%\Programs\Mercury。升级前关闭正在运行的 Mercury，重新执行安装脚本。旧版二进制将备份到安装目录的 backup-* 目录，收到的文件、设备设置及配对密钥沿用现有数据位置。

需要恢复上一次备份时，请运行以下命令。

    powershell -NoProfile -ExecutionPolicy Bypass -File .\Install.ps1 -Rollback

若要卸载，请关闭 Mercury，从开始菜单移除 Mercury 快捷方式，再删除 %LOCALAPPDATA%\Programs\Mercury。应用数据目录 %LOCALAPPDATA%\PeerConnectionDemo 与下载目录 Downloads\PeerDemo 仍保留，确认不再需要配对和历史数据后可手动处理。

选择「仅用蓝牙查找」可通过传统 BLE 和 GATT 发现、认证并转到经典蓝牙 RFCOMM，全程无需 WLAN。Windows 可以监听，手机可以在前台选择这台电脑。默认使用「蓝牙 · 系统配对」。首次连接可能同时涉及应用配对码和系统蓝牙数字确认。只在两端系统弹窗的数字一致时确认。如果只有手机弹出系统配对提示，可打开 Windows 的「设置 → 蓝牙和设备」，检查设备配对状态后重新选择。

若希望仅在应用内建立信任，在 Windows 待命页右下角点击「蓝牙 · 系统配对」，选择「应用独立配对（双方需选择）」，然后选择「仅用蓝牙查找」。Android 在「设备与设置」中选择「仅用蓝牙查找（应用配对）」。根据提示输入一次性应用码。此选项对本次运行的后续查找生效，重新启动 Windows 示例会恢复默认。系统若要求另行配对，请取消并检查双方选择。应用模式不会自动改用系统模式。

命令行使用 `Mercury.exe connect --network bluetooth --pairing application`。也可在 `--mode listen`、`--discovery classic` 或 `--network auto` 中加入 `--pairing application`。省略选项或指定 `--pairing system` 使用系统配对。

点击「配对设备」或「选择设备」进入混合模式。同一设备可以按蓝牙、局域网和 Wi-Fi 直连等介质分行显示。选定的首次连接失败后，需要重新选择。连接时以右下方的链路按钮为准，点击可查看已授权的其他路径，选择后才会切换。当前链路断开时，默认只尝试恢复原路。若加入直连组需要暂时断开已有 Wi-Fi，系统会先请求确认。

连接后可选择或拖入文件，按「发送」确认。使用「收件文件」菜单打开文件夹或在连接前更改收件位置。Windows 与 Android 支持普通文件互传。Kindle 单文件限 1 GiB，仅接受兼容格式，仍需可用的 IP 业务链路。

命令行支持独立选择发现来源。例如仅使用蓝牙查询和 SDP 时，一端运行 `Mercury.exe connect --network bluetooth --mode listen`，另一端运行 `Mercury.exe connect --network bluetooth --discovery classic`。系统可发现性由使用者控制。连接后可用 `links` 列出候选，用 `upgrade lan tcp` 或 `upgrade bluetooth rfcomm` 指定链路。

此版本为联合验收前的开发构建。已执行 Windows Rust 单元测试和原生 SDK CTest，未完成三端真实设备组合和大文件验收。
