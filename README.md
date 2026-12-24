# Claude 等 AI 应用的真实 IP 泄露防护与任务栏实时网速显示

FlClash Guard 是一款 Windows 11 任务栏工具。你可以单独用它看网速，也可以配合 FlClash 或 Clash Verge Rev 开启断线保护。

| AI 应用 IP 防泄露 | 任务栏实时网速 |
| --- | --- |
| 使用 Claude 等 AI 应用时，限制绕过代理的新连接，降低真实公网 IP 暴露的风险。 | 在任务栏左下角实时显示上传和下载速度，点一下就能查看本地与出口 IP 和地区。 |

[下载 Windows x64 版](https://github.com/gaojiefengxswhuhit/FlClashGuard/releases/latest/download/FlClashGuard.exe) · [版本说明与校验值](https://github.com/gaojiefengxswhuhit/FlClashGuard/releases/latest) · [快速上手](#使用) · [恢复网络](#恢复网络)

> **1.8.4 登录后请手动开启保护。** 开发测试中，Microsoft Defender 隔离了一个未公开的登录组件构建，原因尚未确认。本版不再包含登录组件。请勿还原隔离文件或添加安全排除项。
>
> 如果曾开启登录自动保护，建议升级前在旧版「更多 → 设置」关闭。已经升级的用户可在 Windows 任务计划程序中核对并禁用自己的 `FlClashGuard-Logon-…` 任务。升级不会自动删除旧任务。网速显示仍可随登录启动。

## 为什么做这个工具

这个项目源于两个日常需求。用 Claude 时，希望代理短暂掉线后，应用能等代理恢复再联网。上传文件或下载模型时，希望看一眼任务栏就知道传输有没有继续，不用反复打开任务管理器。

## 任务栏实时网速

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/meter-dark.png">
  <img src="docs/meter-light.png" width="168" alt="任务栏网速示例，上行 1.0 MB/s，下行 11.0 MB/s">
</picture>

普通权限启动后即可查看网速，无需启动代理或开启保护。1.8.4 修复了按 Windows 键打开开始菜单时，任务栏遮住网速的问题。

- **上行 ↑** 显示上传速度，**下行 ↓** 显示下载速度。每秒刷新，自动切换 B/s、KB/s、MB/s 等单位。
- **统计整台电脑的流量**。合计正在工作的 Wi-Fi 和有线物理网卡，排除 TUN 虚拟网卡，避免同一份流量被重复计算。数值包含其他应用的流量。
- **左击或右击网速** 打开面板，查看本地和公网出口的 IPv4、IPv6、国旗及地区。点地址即可复制，再点网速即可收起。

## Claude 等 AI 应用的 IP 防泄露

假设你刚查过出口 IP，随后 Wi-Fi 重连，Claude 又发起了一次请求。如果代理尚未恢复，这次请求走了物理网卡直连，服务端就可能看到本地网络的公网 IP。先前那次出口查询无法预测新连接的路径。

开启保护后，Guard 同时限制 IPv4 和 IPv6 的新出站连接，无需禁用 IPv6。规则作用于整台电脑，不读取对话内容，也无需逐个添加应用。

| 可能发生的情况 | 开启保护后的行为 |
| --- | --- |
| 代理核心崩溃或意外退出 | 原有拦截规则继续生效，普通应用新建的公网直连会被拦截。 |
| Wi-Fi 断开重连、切换热点或插上网线 | 在虚拟网卡和双栈路由恢复期间保留拦截，重新识别到有效路径后更新放行规则。 |
| 应用主动绑定物理网卡，尝试绕过 TUN | 即使代理运行正常，普通应用经物理网卡新建的公网直连仍受限制。 |

**保护默认关闭。** 右上角「已就绪」表示检测到代理核心，且两条样本路由都通过对应的虚拟网卡。左上角「保护已开启」才表示拦截规则已经启用并且监测正常。代理客户端自身的 DIRECT 分流仍可能暴露真实公网 IP，详见[保护范围](#范围)。

## 面板预览

<p>
  <img src="docs/home.png" width="340" alt="FlClash 面板示例">
  <img src="docs/verge.png" width="340" alt="Clash Verge 面板示例">
</p>

两张图分别演示使用不同客户端时的面板。地址与地区均为示例数据。

## 支持的客户端

| 客户端 | 系统 Program Files 下的核心文件 | 识别的虚拟网卡名 |
| --- | --- | --- |
| FlClash | `FlClash\FlClashCore.exe` | `FlClash` |
| Clash Verge Rev | `Clash Verge\verge-mihomo.exe` 或 `verge-mihomo-alpha.exe` | `Mihomo`、`Meta`、`Clash Verge` |

两款客户端可以同时安装。建议一次只开一个 TUN。Guard 根据双栈路由自动识别当前客户端，不需要手动选择。规则只给一个核心路径和一张虚拟网卡放行。两条样本路由分属不同客户端，或 Verge 两种核心同时运行且无法区分时，请关闭多余的核心再检查。

已在 FlClash 运行环境核对双栈路由。Clash Verge Rev 2.5.10 已验证安装路径、两个核心的 Windows 应用标识和模拟切换。尚未在 Verge 实际接管网络时做断线拦截测试。自定义安装目录、虚拟网卡名称以及仅启用系统代理的模式不在当前适配范围内。本工具为独立项目，与两个客户端均无官方隶属关系。

## 使用

1. 把 EXE 放到自己有写入权限的独立文件夹，普通权限启动。首次下载可对照发布页的 SHA-256。程序没有 Windows Authenticode 证书签名。
2. 点任务栏左下角的网速。上方是查询服务看到的公网出口，下方是物理网卡的本地地址。点击地址即可复制。分享屏幕前点「隐藏 IP」，需要重查时点「刷新 IP」。IPv6 显示和复制都采用[标准简写](https://www.rfc-editor.org/rfc/rfc5952.html#section-4)，例如 `2001:db8::1`。
3. 如需保护，打开 FlClash 或 Clash Verge 的虚拟网卡模式（TUN），确认面板显示「已就绪」。可以先到「更多 → 网络诊断 → 检查能否开启保护」预检规则。
4. 点「开启保护」并确认管理员授权。在 60 秒内打开常用网站，能正常联网再选「保留保护」。不确认会自动撤销。保护正常时，点「保护详情」可查看应用连接和最近提醒。

适配底部居中、左侧小组件关闭的 Windows 11 主任务栏。全屏或检测到 TrafficMonitor 占位时会让出位置。看不到网速时用 `FlClashGuard.exe --show` 打开面板。若希望登录时显示网速，可将程序快捷方式放入自己的启动文件夹。

### 更多 → 设置

以下两项默认关闭，可以分别开启。

- **后台检查出口** 在面板收起、保护正常且双栈就绪时，每 5 分钟查询一次公网出口。若没有查过，首次检查约在就绪 15 秒后进行。出口 IP 或地区变化时会提醒。
- **FlClash 配置检查** 仅适用于特定规则模板。它在本机读取 `%APPDATA%\com.follow\clash\config.yaml`，检查规则模式、内嵌节点、`Ai` / `Proxies` / `Final` 分组与默认路径、`ai` 规则提供方、`RULE-SET,ai,Ai` 和末尾的 `MATCH,Final`。模板不匹配时会提醒并暂停出口查询。其他订阅请保持关闭。检查文件无法确认核心实际加载的规则和当前选中的节点，也无法阻止核心自身直连。请在代理客户端内修改分流。

## 恢复网络

1. 短时需要直连可选「更多 → 暂停保护 10 分钟」。希望直接上网时，先选「更多 → 关闭保护」，再退出代理。单独退出 Guard 面板会保留已确认的保护规则。
2. 仍然无法联网时，选择「更多 → 紧急恢复网络」，或在程序目录运行 `.\FlClashGuard.exe --recover` 并确认管理员授权。此操作会解除 Guard 的规则。
3. 重启 Windows 也会清除这些非持久规则。本版需要登录后手动开启保护。旧版遗留的计划任务可能再次开启保护，处理方法见页首。

## 范围

- 保护影响整台电脑。Guard 使用 [Windows 筛选平台的连接授权层](https://learn.microsoft.com/en-us/windows/win32/fwp/ale-layers) 限制 IPv4、IPv6 新出站连接。允许选定的 TUN、指定路径的代理核心、回环、DHCP 和部分 IPv6 基础通信。局域网设备、门户认证可能受影响。
- 规则预先生效，后台约每 2.4 秒复查一次网卡。客户端切换后，在同一个 [WFP 事务](https://learn.microsoft.com/en-us/windows/win32/fwp/object-management) 中更新核心和网卡例外，保留默认拦截。失去 TUN 时保留原核心的联网能力，以便它恢复连接。
- 代理核心自身的 DIRECT 分流仍由客户端决定。已有连接、WSL 或虚拟机转发、内核流量、管理员修改以及系统启动阶段均不保证覆盖。面板的出口结果也不能证明所有应用、DNS 或 WebRTC 都经过同一出口。
- **疑似直连提醒** 约每 2 秒在本机检查一次 `Claude.exe`、`ChatGPT.exe` 和 `codex.exe` 已建立的 TCP 连接。可能遗漏短连接、浏览器和 UDP。提醒只供排查，不会更改代理配置。

## 排查监测中断

睡眠唤醒后，若 Windows 筛选引擎暂时无响应，后台会自动重试。出现「正在恢复监测」时，先暂停使用敏感应用，等面板确认保护正常。持续异常时可按上面的步骤恢复网络。

「更多 → 网络诊断 → 最近状态」可打开面板日志 `%LOCALAPPDATA%\FlClashGuard\panel.log` 和监测日志 `%ProgramFiles%\FlClashGuard\monitor.log`。日志记录时间、版本、状态变化、错误码和重试信息。新版后台运行时约每分钟从 Windows 事件缓存汇总本工具的 IPv4、IPv6 拦截次数。缓存可能不完整，零次不能证明没有拦截。日志只保存在本机，不写入 IP 地址或访问内容。每个文件达到约 512 KiB 后轮换，保留一份旧文件。

## 网络查询与隐私
- 网速通过本机网卡收发计数计算。首页本地地址取优先具有网关的单个活动物理接口，IPv6 排除链路本地地址。有多个接口时选中的地址不一定适用于所有目的地。
- 打开首页时会复用 60 秒内的查询结果，过期、网络状态变化或手动刷新时重新查询。开启后台检查后，收起面板也会按上述条件查询。通过 HTTPS 分别查询 ipv4.icanhazip.com 和 ipv6.icanhazip.com 的 Cloudflare trace。获取失败时单独回退到 api.ipify.org 或 api6.ipify.org。地区只取同次响应。查询服务能看到来自该连接的出口 IP，其他应用可能不同。隐藏数字不停止查询。
- 「更多 → 网络诊断」可读本地 IPv6 探测结果。没有配置时只报告是否分配地址。可在 `%LOCALAPPDATA%\FlClashGuard\ipv6-source.txt` 写入 UTF-8 格式的本机日志绝对路径，最后一行格式为 `[2026-01-01 12:00:00] UP`，使用本地时间。支持 UP、DOWN、NO_ADDR、SKIP。超过 155 秒的结果标为过期。只在选择 Wi-Fi 时读取，不启动脚本，不上传日志。保护启用时直连探测可能被拦截。

## 本地地址的地区

如需本地归属地，用普通权限在源码目录运行 `.\install-geo.ps1`。脚本从 [ip2region](https://github.com/lionsoul2014/ip2region/tree/6a53f6acfca7c3a5bdaa953cd1745fc7dc6b920f/data) 下载约 46 MiB 的 IPv4 和 IPv6 数据库，校验后存入 `%LOCALAPPDATA%\FlClashGuard`。重新打开面板即可。没有数据库时显示连接类型或「局域网」。地区查询全部离线完成。

本地公网地址按地址库估计国家、省、市。内网 IPv4 无法单独定位，「同网」表示借用同一物理接口的 IPv6 地区。归属地可能偏离实际位置。若已核实某个 IPv6 /48 网段有误，可在同目录下的 `region-48.txt` 写一行 UTF-8 格式的校正数据，例如 `2001:db8:1::|中国|浙江省|宁波市|0|CN`。仅匹配这个 /48，删除文件即取消校正。

## 更新与构建

启动约 15 秒后、随后每 12 小时从 GitHub Releases 获取 update.txt。也可点「更多 → 设置 → 检查更新」。只有确认后才下载程序，检查内置公钥的 ECDSA P-256 签名和 EXE 的 SHA-256。保护未关闭或权限不合适时暂缓安装。成功替换后重启程序，旧版保留在原目录的 .bak 文件中。需要回退时先关闭保护并退出程序，再将备份恢复为原文件名。

使用 Visual Studio 2022 的 C++ 桌面开发组件与 Windows SDK，运行 `build.cmd`。生成的文件是 `bin\FlClashGuard.exe`。在工程根目录运行 `--self-test`、`--ui-test` 可做离线检查，`--test-network` 会查询双栈出口，`--update-test` 会下载并验证最新发布文件，不执行安装。更新指向本项目，分叉项目发布前请更换更新源和公钥。

旗帜来自 [flag-icons 7.5.0](https://github.com/lipis/flag-icons)，使用 [MIT 许可](LICENSE-flags.txt)，本地内嵌，不联网加载。

配置解析使用 [LibYAML 0.2.5](https://pyyaml.org/download/libyaml/yaml-0.2.5.tar.gz)，[MIT 许可](vendor/libyaml/License)随源码和程序分发。
