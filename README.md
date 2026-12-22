<div align="center">

<img src="ashell/siboot/assets/SibootLogo.png" alt="siboot V" width="120" />

# siboot V 简体中文版

**终端里的 SideInstaller。直接在 iPhone 上侧载，无需电脑，无需证书。**

[![安装](https://img.shields.io/badge/%E5%AE%89%E8%A3%85-siboot--V-2ea44f?style=for-the-badge)](#使用方法)
[![版本](https://img.shields.io/badge/version-2.4.0--zh.3-c48b9a?style=for-the-badge)](ashell#whats-been-tested)
[![平台](https://img.shields.io/badge/platform-iOS%2027%2B-lightgrey?style=for-the-badge&logo=apple)](#要求)
[![运行环境](https://img.shields.io/badge/runs%20in-a--Shell-orange?style=for-the-badge)](https://apps.apple.com/app/id1473805438)

</div>

---

> [!IMPORTANT]
> **这是非官方的简体中文 Fork。**
>
> 原作 siboot 是 [FrizzleM](https://github.com/FrizzleM) 的
> [FrizzleM/siboot](https://github.com/FrizzleM/siboot)，本仓库
> [vaeann/siboot](https://github.com/vaeann/siboot) 在它的基础上把现行 a-Shell 版界面、
> 安装流程、终端提示和常见错误译成简体中文，并跟进上游更新。功能与上游一致，
> 安装和更新只从本仓库下载。本版显示名为 **siboot V**，V 取自 vaeann，由 vaeann 维护；
> 仓库名不变，启动命令为 `sibootv`。
>
> siboot V 需要输入你的 Apple 账号邮箱、密码和验证码。任何人都能 Fork 这份代码，
> 加一行把凭据上传到自己服务器的代码，再冒充同名工具传播。只从本仓库的安装命令安装，
> 不要粘贴其他网站、群聊或视频简介里的 siboot V 命令；想用英文原版，请到官方仓库。

---

## 这是什么

[SideInstaller](https://github.com/FrizzleM/SideInstaller) 能在没有电脑的情况下，
在 iPhone 上安装 SideStore 和 LiveContainer。但 SideInstaller 本身也是侧载应用，
总得先有个东西把它装上。在 iOS 27 上，这个东西可以是 siboot V；iOS 17 到 26
也可以，配合电脑制作的配对文件。

siboot V 是 SideInstaller 的安装引擎，做成一个小巧的程序，运行在
[a-Shell](https://apps.apple.com/app/id1473805438) 或
[a-Shell mini](https://apps.apple.com/app/id1543537943) 里（App Store 免费终端）。
它让 iPhone 与自身配对，用**你自己的 Apple 账号**签名，把应用装到它正在运行的
这台 iPhone 上。无需电脑、无需企业证书、无需另一台设备，也不占免费账号的
3 个应用名额。

它不只是个引导安装器。siboot V 会在 a-Shell 里全屏打开一个页面（没有浏览器工具栏；
全屏打不开时自动退回 a-Shell 自己的浏览器），
界面和工具都照 SideInstaller 的样子：

- **安装** SideInstaller、SideStore、LiveContainer + SideStore、LiveContainer、Madeira、AltStore，
  或从「文件」/链接安装任意 IPA；每个应用的签名和设置方式都与 SideInstaller 一致。
- **我的应用** 显示 siboot V 安装过的应用和各自剩余天数，并能续签；
  `sibootv refresh` 可以从快捷指令续签（[方法](ashell#refreshing-from-shortcuts)）。
- **工具：**配对文件（导出，或交给 SideStore、LiveContainer、StikDebug 等）、
  JIT、证书、权限、这台 iPhone 上的全部侧载应用，以及软件源。

而且它完全开源：它做的每一件事都在这个仓库里，不必只听我一面之词。

## 要求

- iPhone 或 iPad，**iOS 27 或更高**；或 iOS 17 到 26，配合电脑制作的配对文件
  （[方法](ashell#below-ios-27-a-pairing-file-from-a-computer)）
- Wi-Fi
- [a-Shell](https://apps.apple.com/app/id1473805438) 或
  [a-Shell mini](https://apps.apple.com/app/id1543537943)，以及
  [WireGuard](https://apps.apple.com/app/id1441195209)，都在 App Store 免费。
  LocalDevVPN 已从 App Store 下架；以前装过的还能用
  （[蜂窝数据模式（beta）](ashell#mobile-data-mode-beta) 也可以，WireGuard 做不到这一点）
- 你的 Apple 账号（免费账号即可；密码绝不会被保存）

## 使用方法

1. **打开开发者模式。**「设置 › 隐私与安全性 › 开发者模式」，然后重启。
   还没有这个选项？等 siboot V 等待配对时它会出现，到时再打开。
2. **在 WireGuard 中打开回环。**连着 Wi-Fi。回环没开时 siboot V 会告诉你怎么开：
   **保存 Loopback.conf** 会把隧道存到「文件」，再在 WireGuard 里导入
   （轻点 +，再轻点「从文件或压缩包创建」）。也可以从
   [sideinstaller.net/loopback](https://sideinstaller.net/loopback) 获取 Loopback.conf。
   siboot V 自己应答 WireGuard，所以隧道只在 siboot V 运行时承载流量。
   [原理](ashell#loopback-wireguard)。
3. **运行 siboot V。**把下面这行粘贴到 a-Shell（或 a-Shell mini）并按回车：

   ```sh
   curl -fsSL https://raw.githubusercontent.com/vaeann/siboot/main/ashell/install.sh | sh
   ```

   它会安装并打开 siboot V。a-Shell 询问本地网络权限时轻点**允许**。
   siboot V 会在 a-Shell 里打开它的页面。在「安装」标签页选一个应用，轻点**安装**。
4. **配对，只需第一次。**轻点**开始配对**：画中画会让 siboot V 在你去「设置」时
   继续运行，并显示配对码。打开**「设置 › 隐私与安全性 › 开发者模式」**，
   滑到底部，轻点**「与 siboot V 配对」**，输入锁屏密码和 6 位配对码。
   然后回到 a-Shell。
5. **登录。**输入 Apple 账号邮箱、密码和验证码。siboot V 只保存 Apple 返回的
   登录状态，绝不保存密码。
6. **信任。**第一次安装后，在**「设置 › 通用 › VPN 与设备管理」**里信任你的
   Apple 账号。

siboot V 工作时请保持 a-Shell 打开：iOS 会停止后台运行的它。免费账号的应用
有效期 7 天（在**我的应用**里续签）；付费团队的有效期一年。之后在 a-Shell 里
输入 `sibootv` 即可。`sibootv update` 获取最新版本。

完整流程、每个标签页的说明，以及它在 a-Shell 里的运行原理，见
[ashell/README.md](ashell#readme)（上游英文文档，安装命令已换成本仓库）。

### GitHub 被屏蔽时

`raw.githubusercontent.com` 没有回应时，安装命令会自动改走 jsDelivr。
iOS 同时只能开一个 VPN，所以 siboot V 会先用你当前开着的 VPN 下载应用，
之后才要求你打开回环。下载过的文件会保留，之后 GitHub 连不上也能安装。
[详情](ashell#where-github-is-blocked)。

## 能安装什么

| 应用 | 来源 | 安装后交接 |
| --- | --- | --- |
| SideInstaller | 它最新的 GitHub 发布版 | 配对文件 |
| SideStore（vaeann 的版本） | vaeann/SideStore，正式版或每夜版 | 配对文件、Anisette 服务器和证书，它可自行续签 |
| LiveContainer + SideStore（vaeann 的版本） | vaeann/LiveContainer，正式版或每夜版 | 同上，外加 LiveContainer 的证书链接 |
| LiveContainer（vaeann 的版本） | vaeann/LiveContainer，正式版或每夜版 | LiveContainer 的证书链接（无内含 SideStore） |
| Madeira | 它的发布版，或 main 最新构建 | 配对文件和签名账号 |
| AltStore | apps.altstore.io，适用于当前 iOS | 配对文件 |
| 任意 IPA | 「文件」或链接 | 若是以上应用之一，同样交接 |

## 兼容性

| | 是否兼容？ |
| --- | --- |
| iOS 27+，a-Shell 或 a-Shell mini | ✅ 是 |
| iOS 27+，rootshell | ❌ 不再支持：rootshell 移除了 WebAssembly，siboot 1.0 靠它运行（[`rootshell/`](rootshell#readme)，已停更） |
| iOS 27+，Open Minis | ⚠️ 已停更：装有 Open Minis 1.16+ 的设备仍可用，仅 SideInstaller（[`minis/`](minis#readme)） |
| iOS 17–26，a-Shell 或 a-Shell mini | ⚠️ 配合电脑制作的配对文件（idevice_pair、jitterbugpair，或 StikDebug / SideStore 的），在 siboot V 里导入（[方法](ashell#below-ios-27-a-pairing-file-from-a-computer)）；尚未在 iPhone 上实测 |
| iOS 16 及更低 | ❌ 否：请用 [SideInstaller 的其他方法](https://github.com/FrizzleM/SideInstaller#compatibility) |

## siboot V 安全吗？

siboot V 的做法与 SideInstaller 一样：完全本地运行，完全开源。

**你的 Apple 账号只发送给 Apple。**密码只发送到 Apple 的登录服务，
不去其他任何地方，也绝不会被保存。siboot V 只保存 Apple 返回的登录令牌，
日志里从不记录邮箱、密码或验证码。

**没有服务器、没有统计、没有账号。**你的 iPhone 和 Apple 之间没有我的任何东西。

**页面只属于你。**它在这台 iPhone 的回环地址上提供服务，带随机 128 位密钥，
并检查每个请求的主机和来源，所以其他应用、Safari 里的网站、同一 Wi-Fi 下的
任何设备都驱动不了它（[原理](ashell#how-the-page-is-kept-to-this-iphone-and-to-itself)）。

**运行前先校验。**安装命令会用自带的 SHA-256 校验 `siboot.zip`，
对不上就不运行。`sibootv update` 也一样。

> [!WARNING]
> 以上只对**本仓库**和从本仓库发布的版本成立。其他地方的 Fork 或副本
> 可以被改成窃取你输入的 Apple 账号，本仓库不对它们作任何保证。

## 项目结构

| 路径 | 内容 |
| :-- | :-- |
| `ashell/` | siboot 2：给 a-Shell 和 a-Shell mini 的 Python 程序、它的页面，以及 `install.sh`。中文版只汉化这一份 |
| `rootshell/` | siboot 1.0：给 rootshell 的 WebAssembly 程序（已停更） |
| `minis/` | 最早的 siboot，给 Open Minis 的 Linux 终端（已停更） |
| `SideInstaller/` | [SideInstaller](https://github.com/FrizzleM/SideInstaller) 子模块，固定在一个提交，用它的 vendored crates |

推送 `main` 即发布：安装命令和 `sibootv update` 直接从 `main` 读取
`ashell/install.sh` 和 `ashell/bin/siboot.zip`。构建和测试见
[ashell/README.md](ashell#building)。

跟进上游时合并 FrizzleM/siboot 的 `main`，解决中文文案冲突后重新运行
`python3 ashell/build.py` 打包，并更新版本号后缀（如 `2.5.0-zh.1`）。

## 致谢

- [FrizzleM](https://github.com/FrizzleM)：siboot 与 SideInstaller 原作者
- [BariStore](https://github.com/barismd/BariStore)：siboot V 运行所用的 a-Shell 引擎，
  以及更早的 rootshell 引擎（MIT，[声明](ashell/THIRD_PARTY_NOTICES.md)）
- [idevice](https://github.com/jkcoxson/idevice)：设备协议（MIT）
- [StikDebug](https://github.com/StephenDev0/StikDebug)：JIT
- SideStore、LiveContainer、AltStore 和 Madeira：siboot V 安装的应用
- [a-Shell](https://github.com/holzschu/a-shell)：siboot V 运行的终端

<div align="center">

**siboot by [FrizzleM](https://github.com/FrizzleM) · siboot V 简体中文 Fork 由 vaeann 维护**

</div>
