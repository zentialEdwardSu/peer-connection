# Mercury 1.0.0 — Windows x64

支持 Windows 10/11 x64。解压后双击 Mercury.exe 即可打开。三个二进制文件需要保留在同一个文件夹。

在解压目录打开 PowerShell，运行以下命令即可为当前用户安装开始菜单快捷方式。

    powershell -NoProfile -ExecutionPolicy Bypass -File .\Install.ps1

安装目录为 %LOCALAPPDATA%\Programs\Mercury。升级前关闭正在运行的 Mercury，重新执行安装脚本。旧版二进制将备份到安装目录的 backup-* 目录，收到的文件、设备设置及配对密钥沿用现有数据位置。

需要恢复上一次备份时，请运行以下命令。

    powershell -NoProfile -ExecutionPolicy Bypass -File .\Install.ps1 -Rollback

若要卸载，请关闭 Mercury，从开始菜单移除 Mercury 快捷方式，再删除 %LOCALAPPDATA%\Programs\Mercury。应用数据目录 %LOCALAPPDATA%\PeerConnectionDemo 与下载目录 Downloads\PeerDemo 仍保留，确认不再需要配对和历史数据后可手动处理。

点击「配对设备」或「选择设备」即可查找附近设备，已配对的设备显示在线或离线，离线设备不能连接。应用自动选择可用连接。只有可能暂时断开现有 Wi-Fi 时才会请求授权。连接后可选择或拖入文件，按「发送」确认。在「收件文件」菜单可打开文件夹或更改收件位置（连接前）。首次使用需要 Bluetooth 与 WLAN 可用。普通文件支持 Windows/Android 互传，Kindle 单文件限 1 GiB，并仅接受兼容格式。

此版本为联合验收前的开发构建。已执行 Windows Rust 单元测试和原生 SDK CTest，未完成三端真实设备组合和大文件验收。
