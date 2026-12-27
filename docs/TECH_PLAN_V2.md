# VaneLock 技术实施方案 v2（通用 Proxy Health & Kill-Switch 版）

> **文档状态**：修订定稿 v2.0（已吸收 Phase 0 本机实测证据 + 架构审核意见 + 通用开发者定位）
> **产品定位**：面向所有需要固定出口的出海 / AI / 跨境 / 爬虫开发者的 **本地代理健康监控 & 防裸连工具（Proxy Health & Kill-Switch）**（零“防封”玄学承诺，开源口碑优先）
> **目标平台**：macOS（Apple Silicon + Intel）& Windows 10/11（x64）
> **开源仓库**：https://github.com/icesword0760/VaneLock

---

## 1. Phase 0 本机只读实测关键发现（已验证事实，彻底排掉 5 个暗坑）

在动工写一行代码前，我们对本机 macOS 15.7.4 + Clash Verge Rev 2.6.0（Mihomo `v1.19.35`）做了 100% 只读实测，取得以下关键一线事实：

1. **Service Mode 下真实控制 Socket 的发现路径（推翻了旧方案的假设！）**
   - 用户目录的 `clash-verge.yaml` 中写的是过期的用户态临时路径（`/var/folders/.../T/verge-mihomo.sock`，实际不存在）。
   - 真正存活的控制接口必须从运行中的 `verge-mihomo` 进程命令行 `-ext-ctl-unix` 参数动态读取：`/var/run/clash-verge-service/users/<uid>/verge-mihomo.sock`（权限 `0o600`，属主为当前登录用户 UID，无需 root 即可安全只读访问，且天然隔离其他本机用户）。
2. **`GET /configs` 确实不返回 `dns` 字段（坐实 Codex P0-05）**
   - 实测返回 37 个键，包含 **`mode: "rule"`**、**`ipv6: false`**、**`sniffing: true`**、**`find-process-mode: "strict"`**、**`mixed-port: 7897`** 以及完整的 **`tun`** 对象（直接给出精确的运行态接口 **`device: "utun4"`**、`enable: true`、`dns-hijack: ["any:53"]`、`inet4-address: ["198.18.0.1/30"]`）。
   - **但无 `dns` 字段**；且 Service Mode 运行目录 `/Library/Application Support/clash-verge-service/users/<uid>/runtime/config.yaml` 对普通用户不可读。
   - **应对**：DNS 审计改由三方证据组合——① 实测 `/dns/query?name=...`（实测 `HTTP 200` 可用）；② 读 `/connections` 的 `metadata.dnsMode`；③ 读用户目录 `verge.yaml` (`enable_dns_settings`) / `dns_config.yaml` + 外部递归探测参考（绝不声称已读到内核私有内存 DNS 树）。
3. **精确绑定当前 TUN 接口，彻底告别放行全部 `utun*`（解决 Codex P0-11）**
   - `GET /configs` 直接返回 `tun.device = "utun4"`，同时 `route -n get 1.1.1.1` 返回 `interface: utun4 | gateway: 198.18.0.1`。
   - 两者交叉校验即可精确锁定当前 Clash TUN 接口，绝不把 Tailscale 或其他 VPN 的 `utunX` 一并放行。
4. **`ProcessPathRegex` 实测证伪了“纯发 HTTP 探针代表真实应用路由”（坐实 Codex P0-04）**
   - 实测 `/connections` 抓到真实连接：
     `proc=language_server host=daily-cloudcode-pa.googleapis.com rule=ProcessPathRegex:^/Applications/(Claude|Antigravity)\.app/ chains=['Res-Node-US-01', 'Res-Exit-Group']`
   - 这直接证明：如果 VaneLock 自己发请求去探 `googleapis.com`，不会命中 `ProcessPathRegex`，会错判 Antigravity 走默认分组！
   - **结论**：必须以 `/connections` 实时观测到的真实 `process` / `processPath` / `host` / `sniffHost` / `rule` / `chains` 为核心路由证据，采用**四级证据模型**，绝不拿推测冒充实测！
5. **macOS Chrome 防漏策略真实位置**
   - 本机 4 项策略（`QuicAllowed=0`、`DnsOverHttpsMode=off`、`WebRtcIPHandlingPolicy=disable_non_proxied_udp`、`WebRtcLocalIpsAllowedViaUdp=0`）位于用户 `defaults`（`~/Library/Preferences/com.google.Chrome.plist`），而非仅 `/Library/Managed Preferences`；检测引擎需同时查 Managed 与 User plist 两处。

---

## 2. 修订后的产品边界与诚实承诺（彻底修正 Codex P0-01 / P0-02 / P0-03）

1. **三层能力严格拆清、绝不混谈**：
   - **能力 1（底层防裸连 / Kill-Switch）**：防止应用在 Clash 崩溃、退出、休眠唤醒瞬间绕开代理直接通过物理网卡出网。
   - **能力 2（多目标路由与出口漂移监测 + 事后熔断）**：实时观察 Mihomo `/proxies` + `/connections` 变化，一旦偏离基线立即强告警 / 按等级执行熔断。**明确告知用户**：在“0 改 Clash 配置”前提下，这是**实时监测与事后熔断**，物理上无法拦截切错节点后的第 1 个请求包。
   - **能力 3（本地代理体检 & IP 风险画像 & 脱敏修复单）**：把复杂的 DNS/IPv6/浏览器/策略组/IP 画像做成零门槛可视体检，并生成严格白名单脱敏的修复提示词。
2. **明确区分“绕过 Clash 的直连”与“Clash 内部的 DIRECT”**：
   - 防火墙只负责拦“绕过 Clash 走物理网卡”；Clash 内部规则是否把目标放进 `DIRECT` 属于**路由审计结果**，两者分开展示、分开判定。
3. **支持 0 目标「纯防裸连模式」+ 预设模板 + 自定义出海/爬虫/API 目标**：
   - 预设：`Claude (Anthropic)`、`OpenAI / Codex`、`Google / Antigravity`；
   - 支持用户自定义任意业务名称 + 核心域名 + 审查档位（`严格住宅特征` vs `支持区稳定不漂移`）；
   - 全关目标即为「纯防裸连模式」（只守 Clash 存活与底盘防绕行）。
4. **重启后安全策略诚实二选一**：
   - `重启优先恢复联网`（防极端锁死，但开机瞬间若自启动应用先于 Clash 启动存在短暂裸连窗） vs `重启优先维持保护`（需配合桌面独立离线急救恢复），不再同时承诺两者。

---

## 3. 核心架构重构（吸收 Codex 全部 P0 修复）

### 3.1 四级出口证据模型（绝不伪造“已测出 IP”）
| 证据等级 | 取得条件 | UI 展示 | 锁定基线依据 |
| :-: | :--- | :--- | :--- |
| **A 级（实测出口）** | 目标域具备官方来源回显（如 `/cdn-cgi/trace`）且代理链与实际应用一致 | `A级 · 实测出口 198.51.*.*` | 完整原始 IPv4/v6 + 代理链指纹 |
| **B 级（代理链确认）** | 从 `/connections` 真实捕获到目标进程/域名的活跃连接与 `chains`（如 Antigravity 或自定义域） | `B级 · 代理链已确认`（明确标注公网未直接回显） | 代理链指纹 + 同链节点身份 |
| **C 级（规则静态推断）** | 尚无活跃连接，仅按 `/rules` + `/proxies` 推演预期落点 | `C级 · 预计路由（待流量触发确认）` | 仅提示，不伪装实测 |
| **U 级（未知）** | Clash 离线或无法判定 | `出口未知` | 禁止当作有效基线锁定 |

### 3.2 四维独立状态机（取代单一 `locked` 布尔值）
后端 `clashguard-core` 维护 4 个相互独立的状态维度，前端与托盘**严格只读渲染后端确认的事实**：
1. `firewall_state`: `Disabled | Preparing | ArmedVerified | HardBlocked | Recovering | RecoveryFailed`
2. `network_state`: `Healthy | Reconnecting | Offline`（网络切换/唤醒时进入 `Reconnecting` 3–10s 观察期——**保护持续生效不撤防**，只延迟误杀进程，绝不放开裸连窗口！）
3. `session_state`: `Unlocked | LockedGreen | LockedWithWarnings | TrippedDrift | TrippedDown | AwaitingManualRecover`
4. `probe_state`: `Idle | Scanning | Completed | Cancelled`

**硬性状态机不变量（写进 Rust 单元测试强制守门）**：
- 每条探测结果必须携带四元组 `(protection_session_id, network_generation, policy_revision, probe_id)`，旧版本结果绝不覆盖新状态。
- 锁定提交后生成**不可变保护会话快照（Immutable Session）**：锁定期间**冻结**设置页的目标开关与防火墙例外，杜绝“锁定中新加未锁目标”或“关闭漂移目标消掉红灯”。
- **底层比对永远用完整原始 IP / 链指纹**，仅 UI 展示和导出诊断单脱敏；同 `/16` 网段内 IP 变化展示区分标识（如 `198.51.*.* (#10 → #99)`）。
- 阻塞级前提缺失（Clash 离线、防火墙未就绪）**禁止强锁**；仅非阻塞告警允许带告警锁定，且持续亮**黄灯**绝不伪装绿灯。
- **取消硬核漂移后的“短暂放行整个 Mihomo 自动复绿”**（封死 Codex P0-06 二次泄露洞）：切回原策略后进入 `AwaitingManualRecover`，保持断流，由用户手动点击「确认复核恢复」；同时提供**离线自救步骤弹窗 + 桌面 `断网急救.txt`**。
- 启动软件时先读取系统真实遗留防火墙状态，绝不假设“一启动就是未锁定”。
- 统一所有解除入口（主窗解锁 / 托盘解锁 / 设置清除规则 / 卸载）经过同一后端状态机与进程确认流程。

### 3.3 跨平台防火墙与提权路线（结合你的 Apple 开发者账号）

#### macOS 路线（充分利用已有 Apple Developer 账号！）
- **分发与签名**：Developer ID Application 签名 + Apple Notarization 公证，发 GitHub/官网零 Gatekeeper 拦截。
- **提权与守护**：使用 Apple 正规 **`SMAppService` 签名 LaunchDaemon + XPC 连接代码签名校验**（`setConnectionCodeSigningRequirement`），彻底淘汰脆弱的 `sudoers.d` + `osascript`！Helper 仅接受固定枚举动作，不接受任何任意路径/规则字符串/PID。
- **防火墙分两阶段**：
  - **Phase 2A（先做可控实证与个人/极客可用版）**：验证 `pf` 锚点真实挂载位置 + 精确绑定当前 `tun.device`（如 `utun4`）+ 精确既有 state 清理 + `pfctl -E`/`-X` 独立 token 事务恢复；无法证明规则链实际生效时拒绝进入“已武装”。
  - **Phase 2B（正式公开发行终极路线）**：用你的 Apple Developer 账号申请 **`NetworkExtension`（`NEFilterDataProvider` 内容过滤 System Extension）**，实现真正的进程签名级放行（彻底把 `verge-mihomo` 与其他 `root` 服务分开，不碰 `/etc/pf.conf`，原生支持切断既有流，完全符合 Apple TN3165）。

#### Windows 路线（彻底推翻“禁用 180 条原有 Allow 规则”）
- **架构**：**Windows Filtering Platform（WFP）独立 Provider / Sublayer + 最小权限 Windows Service (`ClashGuardService`)**。
  - **绝不批量修改/禁用系统原有几百条防火墙 Allow 规则**！所有阻断与放行只存在于 ClashGuard 自己的 WFP Sublayer 中，解锁/清除/卸载只需移除自有 WFP 事务对象，100% 零残留且不干扰企业 GPO 与其他软件。
  - 放行对象动态绑定已校验签名/目录权限的 `verge-mihomo.exe` 真实进程身份，而非裸路径字符串。
  - 利用 WFP **ALE Reauthorization** 在用户态验证对既有 TCP/UDP 流的即时阻断效果（先验证用户态，不盲目背负内核驱动开发成本）。
  - Named Pipe 严格设置最小 DACL（拒绝远程管道客户端、禁止粗放 `GENERIC_WRITE`、校验调用方会话与身份）。

### 3.4 外部 IP 画像接口稳定性与脱敏安全
- **外部商誉源只作证据参考，永不拥有断网否决权**（第三方 API 挂掉/限流绝不触发断流）。
- 超时与缓存策略：本地 Clash `500ms`；实时出口 `4s`（随网络变更立即失效）；IP 商誉 `4s`（缓存 `6–24h`）；RDAP `6s`（缓存 `1–7d`）；RIPEstat `6s`（缓存 `1–6h`）。同 IP 请求自动去重合并。
- **「一键复制给 AI 修复」白名单脱敏**：绝不直接拼接原始订阅名/节点名/用户名/本地绝对路径/控制密钥（防外部订阅名注入提示词或泄密），固定白名单字段结构 + 展示预览。

---

## 4. 修订后的分阶段实施路线（先交付立即可用且零风险的 Phase 1）

| 阶段 | 交付目标 | 验收硬标准 |
| :--- | :--- | :--- |
| **Phase 1（只读体检与多目标监控 Tauri v2 可用版）** | `vanelock-core` 只读 Mihomo 发现与监听（支持本机 Service Mode `-ext-ctl-unix` 实测路径）+ 整机底座 + 按目标四级证据检测 + 通用预设/自定义目标 + 纯 IP 风险画像 + 1:1 定稿 UI 与菜单栏/托盘 | 本机 macOS 实机跑通：准确识别 `utun4`、分流策略组、Antigravity 路由确认、多浏览器策略、自定义目标添加、全部状态机单元测试全绿 |
| **Phase 2（底层防裸连 Kill-Switch 实证与落地）** | macOS 实证 `pf` 锚点挂载与既有连接阻断（同步提交 Apple `NetworkExtension` System Extension 权限申请）；Windows 实现 WFP + Windows Service（独立 Sublayer，不动原规则）；落地完整 3 项引导式演练（附真实抓包/独立接收端验证报告） | 独立抓包验证：退出 Clash / 关闭 TUN 后，新连接与既有长连接均不再向物理网卡发送违规流量；强杀 UI / 重启服务不丢状态；一键清除 100% 恢复原网 |
| **Phase 3（出口漂移监测 + 双等级熔断 + 公开发行 v1.0）** | 多目标基线冻结会话、同网段完整 IP 漂移判定、标准模式精准进程处置（桌面端/CLI，明示不强杀浏览器）、硬核模式断流 + 手动确认复核、macOS Notarized `.dmg` + Windows 真机实测 `.msi` | 双端真机完整回归（休眠唤醒、Wi-Fi 切换、Docker/Tailscale 共存、软件升级与卸载清理） |

---

## 5. 本机开工前置准备清单
1. 安装 Rust 工具链（`rustup` → `rustc` / `cargo`，当前本机已有 `node v22.16.0` / `pnpm 10.17.1` / `swiftc 6.1.2` / `gh 2.97.0`，仅缺 Rust）。
2. 初始化 VaneLock Rust Workspace + Tauri v2 工程。
