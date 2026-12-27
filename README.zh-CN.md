<div align="center">

# VaneLock

**盯紧你的代理出口，出意外前先把安全带系上。**

开源本地代理健康监控与底层防裸连工具（Proxy Health & Kill-Switch）

[English](README.md) · **简体中文** · [下载安装包](https://github.com/icesword0760/VaneLock/releases) · [反馈问题](https://github.com/icesword0760/VaneLock/issues)

[![License: MIT](https://img.shields.io/badge/License-MIT-059669.svg)](LICENSE)
[![Platform](https://img.shields.io/badge/Platform-macOS%20%7C%20Windows-101c36.svg)](#下载与安装)
[![Tauri v2](https://img.shields.io/badge/Built%20with-Tauri%20v2%20%2B%20Rust-101c36.svg)](#从源码构建)

</div>

---

## 为什么做这个工具？

用代理跑 AI 编程工具、出海业务、跨境后台或固定出口任务时，**最让人担心的从来不是“代理连不上”，而是“你以为它还连着”**：

- Clash 自动更新重启、意外闪退，或者电脑合盖休眠再唤醒的那几秒，TUN 虚拟网卡悄悄掉了，后台客户端顺手直接回退到本机真实 IP；
- 同时开着好几个客户端做分流，以为都走对了出口，其实某一个关联域名或子进程正悄悄走着 `DIRECT`；
- 代理规则本身配对了，但浏览器开着 WebRTC / QUIC / DoH，顺着 UDP 绕开代理把真实出口漏了出去；
- 想换一个新节点，却得自己翻好几个网站查是不是机房 IP、有没有代理标记、DNS 和 IPv6 漏没漏。

**VaneLock** 把这些“平时看不见、出事才发现”的排查项和系统级防裸连兜底，做成了一个轻量的本地开源桌面工具。你可以把它理解成**给代理系上的安全带**——平时放在菜单栏/托盘里完全无感，只在真出意外那一瞬间替你兜住底。

---

## 你可以放心用它的 5 个理由

### 1. 100% 只读 Clash / Mihomo，绝不碰你的配置
自动发现本机运行中的 Mihomo 控制接口（支持 Clash Verge Rev Service Mode 的 Unix Socket 与常规 Loopback HTTP），**不修改你一行 YAML/JS 订阅文件，也不索要任何代理密码**。

### 2. 系统内核级防裸连（Kill-Switch），且零入侵原有规则
- **macOS**：写入独立 `pf` 锚点（`com.vanelock`），精确绑定当前生效的 Clash 虚拟网卡（如 `utun4`），仅放行该虚拟网卡与局域网；一旦 Clash 崩溃或 TUN 断开，系统内核立即阻断其余所有 IPv4/IPv6 出站流量。
- **Windows**：基于官方 **WFP（Windows Filtering Platform）** 独立 Provider / Sublayer 实现，**绝不批量修改或禁用你系统原有的防火墙规则**，关闭保护即可零残留恢复。

### 3. 防火墙真假不用猜，内置 3 步“消防演习”
很多防裸连开关点完心里还是没底——VaneLock 直接内置了一套引导式自检演习：
1. **核验系统内核实装规则**（回读系统真实生效的防火墙规则，绝不自说自话）；
2. **模拟断网防漏实测**（你亲自关掉 Clash TUN，软件向公网发 IPv4 / IPv6 / DNS 测试包，亲眼确认全被拦死）；
3. **一键撤防并复查零残留**（同时自带离线急救恢复命令，任何情况下都不会把电脑锁死）。

### 4. 诚实的四级出口证据，测不到绝不瞎编
严格区分「目标端实测回显 IP（A 级）」「实时活跃连接代理链确认（B 级，适合不回显 IP 的纯路由应用）」「规则静态推断（C 级）」——**绝不拿静态规则猜测冒充真实出口 IP**。
- 内置常用开发目标预设（Claude、OpenAI / Codex、Google / Antigravity），并支持自由添加任意自定义业务域名；
- 每个目标都能按需切换检测标准：**「严格住宅」**（要求本土宽带 ASN 且无代理/机房特征）或 **「地区合规」**（只要在支持地区、0 直连不漂移即可）；
- 如果你只想纯防裸连、不想盯具体业务，把目标全关即可进入 **纯防裸连模式**。

### 5. 多浏览器防漏 + 独立 IP 画像 + 托盘常驻
- 自动审计当前运行中或你勾选常驻守卫的浏览器（Chrome / Edge / Brave / Arc / Vivaldi / Chromium / Firefox / Safari）的 WebRTC、QUIC、DoH 策略，并联合检查 Clash 的 UDP 封堵规则；
- 内置独立 **「IP 画像」** 工具，综合多源 HTTPS 情报（`ipquery.io`、`ipwho.is`、RDAP、RIPEstat）快速排查任意 IP 的住宅/机房与代理风险；
- 顶部菜单栏 / Windows 系统托盘常驻，一眼看清当前锁定与防裸连状态。

---

## 我们把边界也提前说透

- **定位清晰**：VaneLock 是通用的**本地代理健康监控与防裸连工具**，不做玄学承诺，只把路由核验、防漏排查和意外断线拦截这些工程事实做到透明可靠。
- **关于切节点**：在不改动 Clash 配置的前提下，切错节点的监控属于“实时监测 + 事后熔断”；系统级防火墙专门负责拦截“绕过 Clash 走物理网卡”的裸连风险。
- **隐私零上报**：全部检测在本地完成，无遥测、无账号系统、无云端上传。

---

## 下载与安装

前往 **[GitHub Releases](https://github.com/icesword0760/VaneLock/releases)** 下载对应系统的安装包：

| 系统与架构 | 对应安装包 | 当前状态 |
| :--- | :--- | :--- |
| **macOS Apple Silicon (M1–M4)** | `VaneLock_*_aarch64.dmg` | 真机实测通过（含 `pf` 防裸连、内核核验、崩溃恢复） |
| **macOS Intel** | `VaneLock_*_x64.dmg` | CI 构建验证通过 |
| **Windows 10 / 11 (x64)** | `VaneLock_*_x64-setup.exe`（推荐）或 `*.msi` | CI 编译与全量单测通过，欢迎 Windows 真机测试反馈 |

### 首次打开小提示
- **macOS**：当前开源版暂未接入 Apple 公证签名，拖入「应用程序」后首次打开若提示无法验证开发者，在终端执行一次即可：
  ```bash
  xattr -cr /Applications/VaneLock.app
  ```
- **Windows**：若 SmartScreen 弹出未知发布者提示，点击「更多信息」→「仍要运行」；开启硬核防裸连时需要管理员 UAC 授权。

---

## 30 秒上手

1. 照常打开你的 Clash / Mihomo 客户端并启用 TUN 模式；
2. 打开 VaneLock，点击主界面中间的圆盘完成一次体检；
3. 确认出口与防漏项正常后，点右上角 **「锁定」**（默认硬核防裸连），平时最小化到菜单栏 / 托盘即可安心工作；
4. 需要关闭 Clash、切大配置或改走直连前，点右上角 **「解锁」** 即可无残留恢复普通网络。

---

## 从源码构建

欢迎自行审计源码并本地编译（需要 Rust stable、Node.js 20+、`pnpm` 及 [Tauri v2 环境依赖](https://v2.tauri.app/start/prerequisites/)）：

```bash
pnpm install
cargo test --workspace
pnpm tauri dev
```

打包本机正式安装包：

```bash
pnpm tauri build
```

更多架构设计、四级证据模型与状态机不变量，可参阅 [docs/TECH_PLAN_V2.md](docs/TECH_PLAN_V2.md)。

---

## 一起把它打磨得更顺手

如果 VaneLock 刚好帮你在日常出海、AI 开发或固定出口场景里省掉一次提心吊胆，欢迎点一个 **Star** 留作备忘，也顺手让更多有同样困扰的朋友看到它。

使用中遇到任何环境适配问题（尤其是 Windows 真机 WFP 实测反馈、其他代理客户端兼容或新功能建议），都欢迎直接在 [Issues](https://github.com/icesword0760/VaneLock/issues) 留言或提交 PR。

> 开源协议：[MIT License](LICENSE)
