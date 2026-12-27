<p align="center">
  <img src="src-tauri/icons/icon.png" width="128" alt="VaneLock logo">
</p>

<h1 align="center">VaneLock</h1>

<p align="center">
  <strong>给本地代理系上的系统级安全带</strong><br>
  基于 Tauri v2 + Rust 打造的开源本地代理健康监控与防裸连工具（macOS &amp; Windows）。<br>
  100% 只读 Clash / Mihomo，不改一行配置；系统内核级防裸连、内置 3 步实弹自检演习、多目标四级出口证据、多浏览器防漏审计与独立 IP 风险画像。
</p>

<p align="center">
  <a href="https://github.com/icesword0760/VaneLock/actions/workflows/release.yml"><img alt="Release Build" src="https://github.com/icesword0760/VaneLock/actions/workflows/release.yml/badge.svg"></a>
  <a href="LICENSE"><img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-059669"></a>
  <img alt="Stack: Tauri v2 + Rust + pf + WFP" src="https://img.shields.io/badge/stack-Tauri%20v2%20%7C%20Rust%20%7C%20pf%20%7C%20WFP-101c36">
  <img alt="Platforms: macOS and Windows" src="https://img.shields.io/badge/platform-macOS%20%7C%20Windows-2563eb">
  <a href="https://github.com/icesword0760/VaneLock/releases/latest"><img alt="Release" src="https://img.shields.io/github/v/release/icesword0760/VaneLock?color=059669"></a>
</p>

<p align="center">
  <a href="#为什么需要-vanelock">为什么需要它</a> ·
  <a href="#系统级防裸连不动你的原有防火墙">底层防裸连</a> ·
  <a href="#内置-3-步消防演习真假自己验">3 步演习</a> ·
  <a href="#多目标四级出口证据与-ip-风险画像">多目标与画像</a> ·
  <a href="#下载安装">下载安装</a> ·
  <a href="#从源码构建">从源码构建</a> ·
  <a href="#常见问题">常见问题</a> ·
  <a href="README.md">English</a>
</p>

<br>

VaneLock 是一款面向出海开发者、AI 编程重度用户、跨境工作流与固定出口任务的轻量开源桌面伴侣（单包仅 3–5 MB，支持 macOS 与 Windows）。它不替代你的 Clash / Mihomo，也不改动你任何一份订阅配置，只做三件最容易被忽略但最关键的事：**上锁前替你把出口、路由和防漏查清楚；锁定后盯着出口不漂移；万一代理闪退或 TUN 断开，在内核层把外网死死拦住**。

> **项目状态**：持续迭代中，最新双端安装包见 [Releases](https://github.com/icesword0760/VaneLock/releases/latest)。
>
> **v0.1.0 首发亮点**：macOS 原生 `pf` 独立锚点 (`com.vanelock`) 与 Windows 原生 `WFP` 独立子层防裸连、内置 3 步防裸连自检演习、离线急救恢复命令、Claude / Codex / Antigravity 预设与自定义域名、按目标切换「严格住宅 / 地区合规」、多浏览器 WebRTC/QUIC/DoH + Clash UDP 防漏审计、多源 HTTPS 纯 IP 风险画像，以及自适应菜单栏 / 系统托盘状态图标。
>
> **问题与建议**：欢迎在 [GitHub Issues](https://github.com/icesword0760/VaneLock/issues) 反馈环境适配与真机体验（特别欢迎 Windows 端 WFP 实机测试反馈）。

---

## 为什么需要 VaneLock

用本地代理跑 AI 工具、出海业务或固定出口任务时，**最让人头疼的从来不是“代理连不上”，而是“你以为它还连着”**：

- **无声掉线**：Clash 自动更新重启、意外闪退，或电脑合盖休眠再唤醒那几秒，TUN 虚拟网卡悄悄断了，后台客户端顺手回退到本机真实公网 IP；
- **隐蔽直连**：同时开着多个客户端做分流，以为全走对了住宅出口，实际某一个关联域名或子进程正悄悄走着 `DIRECT`；
- **协议旁漏**：代理规则本身没问题，但浏览器开着 WebRTC / QUIC / DoH，顺着 UDP 绕开代理漏了真实出口；
- **难验真伪**：很多“防裸连开关”点完心里还是没底——到底有没有真拦截、万一把自己锁死了怎么救回来，完全是个黑盒。

VaneLock 把这些平时看不见、出事才发现的排查项做成了一个极简圆盘界面，装好后缩进菜单栏 / 托盘，平时完全无感，只在出意外那一瞬间替你兜底。

---

## 核心能力一览

### 100% 只读 Clash / Mihomo，零配置入侵

- 自动发现本机运行中的 Mihomo 控制接口（兼容 Clash Verge Rev Service Mode 的 Unix Socket 与常规 Loopback HTTP）；
- **绝不修改你一行 YAML / JS 配置文件，也不索要任何订阅地址或代理密码**；
- 全部检测在本地完成，无账号、无遥测、无云端上报。

### 系统级防裸连，不动你的原有防火墙

| 平台 | 底层实现 | 安全性与清理机制 |
| :--- | :--- | :--- |
| **macOS**（Apple Silicon / Intel） | 独立 `pf` 锚点 `com.vanelock` | 精确绑定当前 Clash 虚拟网卡（如 `utun4`）与局域网，其余 IPv4/IPv6 出站全拦截；不破坏系统原有规则，崩溃重启自动检测残留规则并支持一键清除 |
| **Windows 10/11**（x64） | 原生 **WFP**（Windows Filtering Platform）独立 Provider / Sublayer | **绝不批量禁用或篡改系统原有防火墙 Allow 规则**；关闭保护即移除自有 Sublayer，零残留恢复原网 |

- **两种重启策略自由选**：「重启优先恢复联网」（不怕开机锁死）或「重启优先维持保护」；
- **自带离线急救保险**：设置页与演练页随时可展开离线终端恢复命令，任何极端情况下都能 10 秒恢复原网。

### 内置 3 步“消防演习”，真假自己验

不靠嘴说“已保护”，让你自己亲手验过才放心：

1. **检查防火墙是否真已生效**：回读系统内核真实加载的规则（而非只看内存状态变量）；
2. **模拟 Clash 崩溃，实测会不会漏真 IP**：手动关掉 Clash TUN，软件直接向公网发送 IPv4 / IPv6 / DNS 测试包，亲眼确认 3 路全被拦死；
3. **关闭防火墙并验证不留残留**：一键移除 VaneLock 规则并回读系统核验零残留。

### 多目标四级出口证据与 IP 风险画像

- **诚实标注四级证据，测不到绝不瞎编**：严格区分「目标端实测回显 IP（A 级）」「活跃连接代理链确认（B 级，适配不回显 IP 的纯路由目标）」「规则静态推断（C 级）」，绝不拿规则猜测冒充实测出口；
- **按目标自由切标准**：支持预设（Claude、OpenAI / Codex、Google / Antigravity）与任意自定义业务域名，每个目标可独立切换 **「严格住宅」**（本土宽带 ASN + 非机房/代理）或 **「地区合规」**（支持地区 + 0 直连不漂移）；全关目标即进入 **纯防裸连模式**；
- **多浏览器防漏 + 独立 IP 画像**：自动审计正在运行或你勾选常驻守卫的 Chrome / Edge / Brave / Arc / Vivaldi / Chromium / Firefox / Safari 的 WebRTC / QUIC / DoH 策略，联合检查 Clash UDP 封堵；内置独立 **IP 画像** 页，汇聚 `ipquery.io`、`ipwho.is`、RDAP、RIPEstat 多源 HTTPS 情报。

---

## 下载安装

前往 **[Releases](https://github.com/icesword0760/VaneLock/releases/latest)** 下载对应安装包（内置 `SHA256SUMS.txt` 校验）：

| 平台与架构 | 安装包 | 当前验证状态 |
| :--- | :--- | :--- |
| **macOS Apple Silicon (M1–M4)** | `VaneLock_*_aarch64.dmg` | 本机真机完整实测（体检、`pf` 防裸连、内核核验、崩溃恢复） |
| **macOS Intel** | `VaneLock_*_x64.dmg` | CI 构建验证通过 |
| **Windows 10 / 11 (x64)** | `VaneLock_*_x64-setup.exe`（推荐）或 `*.msi` | CI 全量编译与 51 项单测通过，欢迎 Windows 真机反馈 |

### 首次使用提示

1. **macOS**：当前开源版暂未接入 Apple 公证签名，拖入「应用程序」后首次打开若提示无法验证开发者，在终端执行一次即可：
   ```bash
   xattr -cr /Applications/VaneLock.app
   ```
2. **Windows**：运行安装向导（如遇 SmartScreen 提示，点「更多信息 → 仍要运行」）；开启硬核防裸连时需要管理员 UAC 授权。
3. 照常打开你的 Clash / Mihomo 并开启 TUN，在 VaneLock 里点圆盘完成一次体检，确认正常后点右上角「锁定」即可放到菜单栏 / 托盘无感守护。

---

## 从源码构建

需要稳定版 Rust & Cargo、Node.js 20+、`pnpm` 以及 [Tauri v2 平台前置依赖](https://v2.tauri.app/start/prerequisites/)。

```bash
pnpm install
cargo test --workspace
pnpm tauri dev
```

打包本机正式安装包：

```bash
pnpm tauri build
```

---

## 项目结构与隐私原则

```text
VaneLock/
├── crates/vanelock-core/      核心引擎：Mihomo 只读发现、四级证据探测、状态机、多源 IP 画像、浏览器审计、macOS pf & Windows WFP 驱动与 3 步演习
├── src-tauri/                 Tauri v2 桌面壳、原生菜单栏 / 系统托盘、权限命令与双端图标
├── src/                       React + TypeScript 扁平化极简监控界面
├── docs/TECH_PLAN_V2.md       架构设计、四级证据模型与安全不变量文档
└── .github/workflows/         macOS (arm64 + x64) 与 Windows (x64) 自动发版流水线
```

- **边界透明**：VaneLock 是通用的**本地代理健康监控与防裸连工具**，不做玄学承诺；在 0 修改 Clash 配置的前提下，节点切换监控属于实时监测与事后熔断，底层防火墙专门拦截绕过 Clash 走物理网卡的意外直连。
- **数据留在本地**：偏好配置仅存于本机应用数据目录，不上传节点名、订阅信息或本机路径。

---

## 常见问题

**如果 Clash 稳稳开着不动，撤不撤防有区别吗？**
平时用起来完全没区别，撤防不会断网也不会改 Clash 配置。区别只在出意外那一瞬间：锁着等于系安全带，Clash 闪退或 TUN 掉线时系统内核立刻拦死外网；撤防等于解开安全带，需要关 Clash、改大配置或连公司 VPN 时再解锁即可。

**锁定期间突然变黄提示“待复核”，是断网了吗？**
不是。只要左上角还是绿色的「防裸连生效中」而不是红灯「已硬断流」，网络和防裸连都没有断，通常是住宅代理偶发单次 IP 复测超时。点一下圆盘重测或等下轮自动复核就会恢复绿灯。

**必须用 Claude / Codex 才能用 VaneLock 吗？**
不需要。内置的 3 个目标只是常见示例，你可以在设置页添加任意自定义业务域名，也可以把所有目标全关，把它当成纯粹的系统级 Clash 防裸连安全带。

---

## 开源协议

基于 [MIT License](LICENSE) 开源，你可以自由使用、审计、修改和分发。

---

如果 VaneLock 帮你在日常出海、AI 开发或固定出口任务里省下了一点提心吊胆，欢迎点个 ⭐。
