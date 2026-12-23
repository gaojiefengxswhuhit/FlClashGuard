# FlClash Guard

Windows 11 x64 任务栏网速和 FlClash TUN 断线保护工具。独立项目，与 FlClash 官方无隶属关系。

[下载最新正式版](https://github.com/gaojiefengxswhuhit/FlClashGuard/releases/latest) · [FlClashGuard.exe](https://github.com/gaojiefengxswhuhit/FlClashGuard/releases/latest/download/FlClashGuard.exe)

![面板示例，地址与地区均为演示数据](docs/home.png)

## 使用

1. 把 EXE 放到自己有写入权限的独立文件夹，普通权限启动。首次下载可对照发布页的 SHA-256。程序没有 Windows Authenticode 证书签名。
2. 点任务栏左下角的网速显示。上方是查询服务看到的公网出口及地区，下方是物理网卡的本地地址。点击地址复制，分享屏幕时可在「更多」中隐藏。IPv6 显示和复制使用 [RFC 5952](https://www.rfc-editor.org/rfc/rfc5952.html#section-4) 简写，例如 `2001:db8::1`。
3. 如需保护，先启用 FlClash TUN 并确认双栈路由就绪，再点「开启保护」。管理员确认后有 60 秒试用时间。用常用网站验证网络，正常才选择保留。未确认会撤销试用。
4. 先关闭保护再退出 FlClash。退出 Guard 的界面不会移除已保留的保护。若网络受限，在「更多」中选择「紧急恢复网络」，或运行 `FlClashGuard.exe --recover` 并确认管理员授权。重启也会清除本程序的非持久规则。

适配底部居中、左侧小组件关闭的 Windows 11 主任务栏。全屏或检测到 TrafficMonitor 占位会让出位置。看不到网速时用 `FlClashGuard.exe --show` 打开面板。程序不自动写入启动项。希望登录启动时，可把快捷方式放入自己的启动文件夹。保护仍需手动开启。

## 范围

- 保护默认关闭。适配系统 Program Files 下的 FlClash 及名为 FlClash 的 Meta Tunnel 虚拟网卡。WFP 在 IPv4、IPv6 出站连接授权阶段限制新连接，涉及整台电脑。允许 TUN、指定安装路径的代理核心、回环、DHCP 和部分 IPv6 基础通信。局域网设备、门户认证可能受影响。
- 规则不阻止核心自身的 DIRECT 分流。不能保证覆盖已有连接、虚拟机转发、内核流量或管理员修改，也不提供系统启动阶段的保护。
- 每秒读取物理 Wi-Fi 和以太网收发计数之差。首页本地地址取优先具有网关的单个活动物理接口，IPv6 排除链路本地地址。有多个接口时选中的地址不一定适用于所有目的地。
- 每次打开面板和首页停留约一分钟时，通过 HTTPS 分别查询 ipv4.icanhazip.com 和 ipv6.icanhazip.com 的 Cloudflare trace。获取失败时单独回退到 api.ipify.org 或 api6.ipify.org。地区只取同次响应。查询服务能看到来自该连接的出口 IP，其他应用可能不同。隐藏数字不停止查询。
- 「更多 → 保护工具」可读本地 IPv6 探测结果。没有配置时只报告是否分配地址。可在 `%LOCALAPPDATA%\FlClashGuard\ipv6-source.txt` 写入 UTF-8 格式的本机日志绝对路径，最后一行格式为 `[2026-01-01 12:00:00] UP`，使用本地时间。支持 UP、DOWN、NO_ADDR、SKIP。超过 155 秒的结果标为过期。只在选择 Wi-Fi 时读取，不启动脚本，不上传日志。保护启用时直连探测可能被拦截。

## 本地地址的地区

如需本地归属地，用普通权限在源码目录运行 `.\install-geo.ps1`。脚本从 [ip2region](https://github.com/lionsoul2014/ip2region/tree/6a53f6acfca7c3a5bdaa953cd1745fc7dc6b920f/data) 下载约 46 MiB 的 IPv4 和 IPv6 数据库，校验后存入 `%LOCALAPPDATA%\FlClashGuard`。重新打开面板即可。没有数据库时显示连接类型或「局域网」。地区查询全部离线完成。

本地公网地址按地址库估计国家、省、市。内网 IPv4 无法单独定位，「同网」表示借用同一物理接口的 IPv6 地区。归属地可能偏离实际位置。若已核实某个 IPv6 /48 网段有误，可在同目录下的 `region-48.txt` 写一行 UTF-8 格式的校正数据，例如 `2001:db8:1::|中国|浙江省|宁波市|0|CN`。仅匹配这个 /48，删除文件即取消校正。

## 更新与构建

启动约 15 秒后、随后每 12 小时从 GitHub Releases 获取 update.txt。也可点「更多 → 检查更新」。只有确认后才下载程序，检查内置公钥的 ECDSA P-256 签名和 EXE 的 SHA-256。保护未关闭或权限不合适时暂缓安装。成功替换后重启程序，旧版保留在原目录的 .bak 文件中。需要回退时先关闭保护并退出程序，再将备份恢复为原文件名。

使用 Visual Studio 2022 的 C++ 桌面开发组件与 Windows SDK，运行 `build.cmd`。生成的文件是 `bin\FlClashGuard.exe`。在工程根目录运行 `--self-test`、`--ui-test` 可做离线检查，`--test-network` 会查询双栈出口，`--update-test` 会下载并验证最新发布文件，不执行安装。更新指向本项目，分叉项目发布前请更换更新源和公钥。

旗帜来自 [flag-icons 7.5.0](https://github.com/lipis/flag-icons)，使用 [MIT 许可](LICENSE-flags.txt)，本地内嵌，不联网加载。
