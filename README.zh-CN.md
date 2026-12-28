<p align="center">
  <img src="src-tauri/icons/icon.png" width="128" alt="VaneLock logo">
</p>

<h1 align="center">VaneLock</h1>

<p align="center">
  <strong>给本地代理系上的系统级安全带</strong><br>
  基于 Tauri v2 + Rust 打造的开源本地代理健康监控与防裸连工具（macOS &amp; Windows）。<br>
  100% 不修改 Clash 配置文件（YAML/JS）；系统级防裸连、内置 3 步连通性演练、多目标四级出口证据、多浏览器防漏审计与独立 IP 风险画像。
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
  <a href="#系统级防裸连">底层防裸连</a> ·
  <a href="#内置-3-步连通性演练">3 步演习</a> ·
  <a href="#多目标四级出口证据与-ip-风险画像">多目标与画像</a> ·
  <a href="#下载安装">下载安装</a> ·
  <a href="#从源码构建">从源码构建</a> ·
  <a href="#常见问题">常见问题</a> ·
  <a href="README.md">English</a>
</p>

<br>

VaneLock 是一款面向出海开发者、AI 编程重度用户、跨境工作流与固定出口任务的轻量开源桌面伴侣（支持 macOS 与 Windows）。它不替代你的 Clash / Mihomo，也不改动你任何一份订阅配置，**上锁前检查出口、路由和防漏条件，锁定后监测出口变化，并在武装期间通过系统防火墙限制绕过 TUN 的出站流量**。Clash 短暂重载时保留现有规则，恢复后重新核验，避免自动紧急硬断流导致长期断网。

> **最新版本（`v0.4.0`）** — macOS（Apple Silicon & Intel）与 Windows（x64）双端安装包见 [Releases](https://github.com/icesword0760/VaneLock/releases/latest)，支持应用内一键自动更新。
>
> **问题与建议**：欢迎在 [GitHub Issues](https://github.com/icesword0760/VaneLock/issues) 反馈环境适配与真机体验（特别欢迎 Windows 端 WFP 与服务模式实机测试反馈）。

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

### 100% 不修改 Clash 配置文件（YAML/JS）

- 自动发现本机运行中的 Mihomo 控制接口（兼容 Clash Verge Rev Service Mode 的 Unix Socket 与常规 Loopback HTTP）；
- **100% 不修改 Clash 配置文件（YAML/JS），也不索要订阅地址或代理密码**。
- 标准锁定仅监测、报警。**硬核锁定可能通过本地 Mihomo 控制接口，关闭已确认漂移或命中 `DIRECT` 的活跃连接**，执行前逐条核验目标、进程、域名和实际代理链。自定义域名、浏览器标签页、缺失进程身份或归属不明确的连接只提醒。软件不会终止目标进程。
- 检测由本地应用执行，无账号、无遥测、无自动诊断上传。出口探测与 IP 画像仍会请求对应的外部服务。

### 系统级防裸连

| 平台 | 底层实现 | 安全性与清理机制 |
| :--- | :--- | :--- |
| **macOS**（Apple Silicon / Intel） | 独立 `pf` 锚点 `com.vanelock` | 限制 IPv4/IPv6 出站，并保留明确的 TUN、Clash/root 与可选局域网例外，记录绑定接口与残留规则。PF 与系统、其他网络软件规则可能相互影响，需要真机验收。 |
| **Windows 10/11**（x64） | 原生 **WFP**（Windows Filtering Platform）独立 Provider / Sublayer | 保持原有 Windows 防火墙规则不变，使用自有过滤器与明确的 TUN、Mihomo 例外，核验接口绑定，撤防后检查规则残留。 |

- 可选「重启优先恢复联网」或「重启优先维持保护」，设置与演练页保留离线急救命令。
- Clash 短暂重载、控制接口暂时不可达、单次出口回显超时，都不会自动触发全网紧急硬断流。原 TUN 恢复且防火墙绑定仍有效时，恢复监测无需重新安装规则或弹出管理员授权。
- 当前 TUN 改变后，保留现有保护并提示重新绑定，或由用户解锁后重建。规则仍绑定旧网卡时不能显示锁定正常，更新失败必须保留已有保护。
- 未安装服务时，普通用户重启应用后，磁盘保护记录会标明「未核验」。残留紧急硬断流使用红色警示并提供清除入口。防火墙残留不代表原来的出口监测会话已恢复，重新锁定前需要重新确认基线。
- 全网紧急硬断流只由用户主动触发，普通异常和漂移不会自动执行。

### 选哪种防裸连授权模式？

在「设置 → 底层防裸连防火墙」中管理。这里的服务只负责 VaneLock 的防火墙操作。macOS 上的代理核心仍需在 Clash Verge 中单独开启 Service Mode。

| 模式 | 何时需要管理员权限 | 绿灯能说明什么 |
|---|---|---|
| **按需授权（默认）** | macOS 在写入、撤防、重新绑定和手动核验时授权。Windows 需以管理员身份启动应用才能写入 WFP。 | 「防裸连已启用」表示本次写入或手动核验成功。普通用户运行的 macOS 应用会检查本次开机记录、TUN 名称和内核编号，无法感知只在内核中被删除的规则。可在演练页手动核验。 |
| **服务模式（可选）** | 安装、更新、修复或卸载服务时授权。运行正常时，锁定、解锁、重绑和核验都无需重复授权。 | 「防裸连规则已核验」表示最近一次回读的 PF 或 WFP 规则与预期相符。应用运行期间每 15 秒检查一次，网络变化时额外复查。两次检查之间仍有时间间隔，退出应用后没有定时提醒。 |

服务只允许查询、核验、武装、紧急断流和撤防。它在本机核对调用进程、安装用户、随机凭据和版本，自行生成规则，不提供任意命令、规则文本或文件读写接口。Windows 服务仅接受已受保护的 Program Files 标准安装目录中的受支持 Mihomo 程序。移动应用后请修复服务，升级应用后如有版本提示请更新服务。

锁定时不能变更服务。若服务失联或版本不匹配，可先暂停敏感应用，再确认解锁并授权紧急撤防。卸载前须清除残留保护，卸载后回到按需授权。规则异常只会告警，不会自动重装或切断整机网络。

macOS 放行规则显式使用 `no state`，拦截只针对出站。普通锁定和重绑不会清空其他应用或旧版规则留下的 PF 连接状态。内核规则核验不等于抓包验证，升级前已有的长连接仍需单独验收。

应用启动 5 秒后静默检查更新，之后每 4 小时检查一次。检查失败不弹窗，下载中、已下载待安装或安装中不会覆盖当前更新状态。

### 内置 3 步连通性演练

演练用于检查已加载的规则和指定连通路径。超时或连接被拒绝本身无法证明物理网卡没有发出任何数据包。

1. **核验内核规则**，权限允许时回读系统防火墙实际加载的规则。
2. **暂停 TUN 后探测连通性**，检查指定 IPv4、IPv6 与 DNS 目标。
3. **撤防并核验残留**，移除 VaneLock 规则并检查清理结果。

已有 TCP/UDP 长连接、TUN 消失、休眠唤醒、接口复用和网络切换，都需要在 macOS、Windows 真机上独立抓取物理网卡流量验收，才能支持零泄漏结论。

### 多目标四级出口证据与 IP 风险画像

- **诚实标注四级证据，测不到绝不瞎编**：严格区分「目标端实测回显 IP（A 级）」「活跃连接代理链确认（B 级，适配不回显 IP 的纯路由目标）」「规则静态推断（C 级）」，绝不拿规则猜测冒充实测出口；
- **按目标自由切标准**：支持预设（Claude、OpenAI / Codex、Google / Antigravity）与任意自定义业务域名，每个目标可独立切换 **「严格住宅」**（本土宽带 ASN + 非机房/代理）或 **「地区合规」**（支持地区 + 0 直连不漂移）；全关目标即进入 **纯防裸连模式**；
- **多浏览器防漏 + 独立 IP 画像**：自动审计正在运行或你勾选常驻守卫的 Chrome / Edge / Brave / Arc / Vivaldi / Chromium / Firefox / Safari 的 WebRTC / QUIC / DoH 策略，联合检查 Clash UDP 封堵；内置独立 **IP 画像** 页，汇聚 `ipquery.io`、`ipwho.is`、RDAP、RIPEstat 多源 HTTPS 情报。

---

## 下载安装

前往 **[Releases](https://github.com/icesword0760/VaneLock/releases/latest)** 下载对应安装包（内置 `SHA256SUMS.txt` 校验）：

| 平台与架构 | 安装包 | 当前验证状态 |
| :--- | :--- | :--- |
| **macOS Apple Silicon (M1–M4)** | `VaneLock_*_aarch64.dmg` | 旧版有本机测试记录，v0.3.0 防火墙与独立抓包验收仍待完成。 |
| **macOS Intel** | `VaneLock_*_x64.dmg` | 旧版有 CI 构建记录，v0.3.0 真机验收仍待完成。 |
| **Windows 10 / 11 (x64)** | `VaneLock_*_x64-setup.exe`（推荐）或 `*.msi` | 编译与单测不能证明 WFP 零泄漏，v0.3.0 真机验收仍待完成。 |

### 首次使用提示

1. **macOS**：当前开源版暂未接入 Apple 公证签名，拖入「应用程序」后首次打开若提示无法验证开发者，在终端执行一次即可：
   ```bash
   xattr -cr /Applications/VaneLock.app
   ```
2. **Windows**：运行安装向导（如遇 SmartScreen 提示，点「更多信息 → 仍要运行」）；默认模式请以管理员身份启动，或在设置中通过一次 UAC 授权安装服务模式。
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
├── crates/vanelock-core/      核心引擎：Mihomo 发现、四级证据探测、状态机、逐目标止损、本地事件日志、多源 IP 画像、浏览器审计、防火墙驱动与演练
├── crates/vanelock-service/   可选系统服务入口，与桌面端共享受限协议和防火墙驱动
├── src-tauri/                 Tauri v2 桌面壳、原生菜单栏 / 系统托盘、权限命令与双端图标
├── src/                       React + TypeScript 扁平化极简监控界面
├── docs/TECH_PLAN_V2.md       架构设计、四级证据模型与安全不变量文档
└── .github/workflows/         macOS (arm64 + x64) 与 Windows (x64) 自动发版流水线
```

- **防护范围** — 系统规则限制应用绕过 Clash 出网，同时给 Clash 本身保留出网例外，macOS 还保留 root 的 TCP/UDP 例外。因此不能保证阻止 Clash 内部 `DIRECT`，已有连接与其他规则共存的情况仍需各平台实测。
- **逐目标止损** — 硬核模式仅能自动关闭已确认异常的真实活跃连接。静态规则猜测、仅探针 IP 变化都不能授权断连。同节点 IP 变化约 1.5 秒后使用独立新连接复测。关闭连接发生在发现异常之后，客户端仍可能重连，尚不具备无人值守任务的持续目标隔离能力。
- **如实统计** — 漂移卡分别显示请求关闭数、回读后确认消失数等结果，HTTP 200/204 本身不能证明成功关闭。「已切回原节点，重新检测」保留原基线，解锁后才能由用户重新锁定新出口。
- **本地事件日志** — `<app_data_dir>/events.log` 仅记录白名单字段，轮转日志总容量限制为 200 KB，Unix 权限为仅用户可读写（`0600`）。字段包括带时区时间戳、递增序号、枚举事件与状态、固定原因码、匿名目标编号。日志排除原始及掩码 IP、节点或组名、自定义名称或域名、密钥、本机路径及原始错误。日志写入失败不影响保护。
- **数据留在本地** — 偏好配置保存在本机，没有遥测或自动诊断上传。出口探测和 IP 画像仍会联系相应外部服务。

---

## 常见问题

**如果 Clash 稳稳开着不动，撤不撤防有区别吗？**
撤防会移除 VaneLock 的系统保护，不会修改 Clash 配置。如果现有防火墙正在阻断流量，或仍绑定旧 TUN，撤防可能恢复联网，同时也会移除这层保护。操作前请查看当前防火墙提示。

**锁定期间突然变黄提示“待复核”，是断网了吗？**
单次出口回显超时可能让圆盘变黄，现有规则仍会保留。但黄色本身无法保证网络畅通，也无法证明防火墙绑定仍有效。请查看防火墙提示是否存在旧网卡绑定或未核验问题，再重新检测。原 TUN 恢复且绑定有效时，恢复监测不会重新安装规则或索要管理员授权。

**必须用 Claude / Codex 才能用 VaneLock 吗？**
不需要。内置的 3 个目标只是常见示例，你可以在设置页添加任意自定义业务域名，也可以把所有目标全关，把它当成纯粹的系统级 Clash 防裸连安全带。

---

## 开源协议

基于 [MIT License](LICENSE) 开源，你可以自由使用、审计、修改和分发。

---

如果 VaneLock 帮你在日常出海、AI 开发或固定出口任务里省下了一点提心吊胆，欢迎点个 ⭐。
