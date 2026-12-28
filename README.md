<p align="center">
  <img src="src-tauri/icons/icon.png" width="128" alt="VaneLock logo">
</p>

<h1 align="center">VaneLock</h1>

<p align="center">
  <strong>A seatbelt for your local proxy — monitor exit drift and verify OS firewall protection</strong><br>
  Built with Tauri v2 + Rust for macOS and Windows. Clash configuration files (YAML/JS) stay unchanged —<br>
  with native <code>pf</code> &amp; <code>WFP</code> Kill-Switch, built-in 3-step leak drills, 4-level multi-target routing evidence, multi-browser WebRTC/QUIC/DoH audit, and pure-IP risk profiling.
</p>

<p align="center">
  <a href="https://github.com/icesword0760/VaneLock/actions/workflows/release.yml"><img alt="Release Build" src="https://github.com/icesword0760/VaneLock/actions/workflows/release.yml/badge.svg"></a>
  <a href="LICENSE"><img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-059669"></a>
  <img alt="Stack: Tauri v2 + Rust + pf + WFP" src="https://img.shields.io/badge/stack-Tauri%20v2%20%7C%20Rust%20%7C%20pf%20%7C%20WFP-101c36">
  <img alt="Platforms: macOS and Windows" src="https://img.shields.io/badge/platform-macOS%20%7C%20Windows-2563eb">
  <a href="https://github.com/icesword0760/VaneLock/releases/latest"><img alt="Release" src="https://img.shields.io/github/v/release/icesword0760/VaneLock?color=059669"></a>
</p>

<p align="center">
  <a href="#why-vanelock">Why VaneLock</a> ·
  <a href="#os-level-kill-switch">Kill-Switch</a> ·
  <a href="#built-in-3-step-connectivity-drill">3-Step Drill</a> ·
  <a href="#4-level-multi-target-evidence--ip-profiler">Multi-Target &amp; IP</a> ·
  <a href="#download">Download</a> ·
  <a href="#build-from-source">Build</a> ·
  <a href="#faq">FAQ</a> ·
  <a href="README.zh-CN.md">简体中文</a>
</p>

<br>

VaneLock is a lightweight open-source desktop **Proxy Health Monitor & Kill-Switch** for macOS and Windows built for AI coding tools, cross-border workflows, and fixed-exit pipelines running Clash / Mihomo. It never replaces your proxy client and never edits a single line of your Clash config — it verifies your exit and leak posture before you lock, watches for route drift while locked, and uses OS firewall rules to restrict non-TUN outbound traffic while armed. Short Clash reloads keep those rules in place without automatically escalating to a whole-machine emergency block.

> **Latest Release (`v0.4.0`)** — Prebuilt macOS (Apple Silicon & Intel) and Windows (x64) installers are available on [Releases](https://github.com/icesword0760/VaneLock/releases/latest), with built-in GitHub auto-updates.
>
> **Feedback**: Open an issue on [GitHub Issues](https://github.com/icesword0760/VaneLock/issues) (real-machine Windows WFP & Service Mode feedback is especially welcome).

---

## Why VaneLock

When you depend on a fixed proxy exit, **the real risk isn't when the proxy goes down — it's when you don't notice it went down**:

- **Silent fallbacks**: Clash auto-updates, crashes, or drops TUN for a few seconds after sleep/wake, and background apps quietly fall back to your real home IP.
- **Hidden `DIRECT` leaks**: Split-routing looks green on paper while a related domain or helper process bypasses the proxy.
- **UDP / browser leaks**: WebRTC, QUIC, or DoH bypasses your proxy rules quietly in the background.
- **Black-box toggles**: Most kill-switch toggles give you zero proof that traffic is actually blocked — or how to recover cleanly if something breaks.

VaneLock puts all of these checks and a real OS-level Kill-Switch into one calm, local-only desktop companion that sits unobtrusively in your menu bar or system tray.

---

## Core Capabilities

### 100% No Changes to Clash Configuration Files (YAML/JS)

- Auto-discovers your running Mihomo controller (supports Clash Verge Rev Service Mode Unix sockets as well as loopback HTTP controllers).
- **Never modifies your Clash configuration files (YAML/JS) and never asks for proxy passwords or subscription URLs.**
- Standard Lock monitors and alerts. **Hardcore Lock may close confirmed drifted or `DIRECT` active connections through the local Mihomo controller** after validating each connection’s target, process, domain, and route. Custom domains, browser tabs, missing process identity, and ambiguous matches receive alerts only. It never terminates target processes.
- Runs locally with no account, telemetry, or automatic diagnostic upload. Exit probes and IP intelligence still contact their configured external services.

### OS-Level Kill-Switch

| Platform | Driver | Safety & Cleanup |
| :--- | :--- | :--- |
| **macOS** (Apple Silicon & Intel) | Independent `pf` anchor (`com.vanelock`) | Restricts outbound IPv4/IPv6 with explicit TUN, Clash/root, and optional LAN exceptions. Tracks the bound TUN and residual rules. PF can interact with system and third-party rules, so deployment needs real-machine validation. |
| **Windows 10/11** (x64) | Native **WFP** (Windows Filtering Platform) Provider & Sublayer | Leaves existing Windows Firewall rules unchanged. Uses VaneLock-owned filters with TUN and Mihomo exceptions, checks interface binding, and verifies removal when disarming. |

- Choose **Restore network on reboot** or **Keep protection on reboot**. Offline rescue commands remain available.
- A short reload, unavailable controller, or single trace timeout never automatically invokes emergency hard-blocking. If the original TUN returns with a valid firewall binding, monitoring resumes without reinstalling the firewall.
- If the active TUN changes, VaneLock keeps existing protection and requires explicit rebinding or unlock/rebuild. It cannot show a healthy lock while the firewall remains bound to an old interface. A failed update must preserve existing protection.
- Without the service, after a non-admin restart, a protection record is labeled **unverified**. A residual emergency block gets an urgent red warning and clear action. Firewall persistence does not restore the previous drift-monitoring session. Confirm a new baseline before locking again.
- Emergency whole-machine hard-blocking is a manual action. Ordinary drift alerts never invoke it automatically.

### Choosing an authorization mode

In **Settings → Firewall**, choose how VaneLock accesses the OS firewall. The optional VaneLock service is independent of Clash Verge Service Mode, which the macOS proxy core still needs.

| Mode | Administrator access | What a green indicator means |
|---|---|---|
| **On demand (default)** | On macOS, approve arm, clear, rebind and manual verification individually. On Windows, start VaneLock as administrator to change WFP. | Protection was verified in this app session. An unprivileged Mac checks the boot records, TUN name and interface index. Changes made only in the kernel require a manual check in Drills. |
| **Service (optional)** | Authorize installation, repair, upgrade or removal. A healthy service handles routine changes without another prompt. | The most recent PF or WFP read matched the expected rules. While the app runs, it checks every 15 seconds and on network changes. Changes between checks can go undetected until the next check. Quitting the app stops monitoring and notifications. |

Only status, verify, arm, emergency block and clear are available over local IPC. The helper checks the installing account, executable, random credential and versions, then builds its own rules. It accepts no arbitrary commands, rule text or file operations. Windows service mode requires a supported Mihomo executable in a protected standard Program Files installation. Repair the service after moving the app and update it when the versions differ.

Unlock before changing modes and clear any residual rules before uninstalling. If the helper is unavailable or incompatible, a confirmed unlock can use a separate administrator prompt for emergency removal of protection. Uninstalling the service restores on-demand authorization. A failed check raises an alert without automatically replacing rules or blocking the whole machine.

macOS uses explicit `no state` pass rules and outbound-only blocks. Normal arming and rebinding leave existing PF states intact, including states created by previous versions. Kernel verification alone cannot establish the behavior of those connections.

Silent update checks start five seconds after launch and repeat every four hours. They leave ongoing downloads, verified installers and installations alone.

### Built-In 3-Step Connectivity Drill

The drill checks loaded rules and selected connectivity paths. A timeout or refused connection alone cannot prove that no packet left the physical interface.

1. **Kernel Rule Verification** reads back actual rules when permissions allow.
2. **Connectivity Probe After Pausing TUN** checks selected IPv4, IPv6, and DNS destinations.
3. **Disarm & Residue Verification** removes VaneLock rules and checks for leftovers.

Existing TCP/UDP sessions, TUN disappearance, sleep/wake, interface reuse, and network switching still require independent physical-interface packet capture on both macOS and Windows before a zero-leak claim is justified.

### 4-Level Multi-Target Evidence & IP Profiler

- **Honest evidence grades**: Separates direct target-side IP echoes (`Grade A`), live `/connections` proxy-chain confirmation (`Grade B`, including route-only apps), and static rule inference (`Grade C`) — never fakes an IP it didn't measure.
- **Flexible per-target policies**: Presets for Claude, OpenAI / Codex, and Google / Antigravity plus arbitrary custom domains, each switchable between *Strict Residential* and *Region Compliant* — or disable all targets for **Kill-Switch-Only mode**.
- **Multi-Browser Leak Audit & Pure-IP Profiler**: Audits active or guarded browsers (Chrome, Edge, Brave, Arc, Vivaldi, Chromium, Firefox, Safari) for WebRTC / QUIC / DoH hardening plus Clash UDP blocking rules, paired with multi-source HTTPS IP intelligence (`ipquery.io`, `ipwho.is`, RDAP, RIPEstat).

---

## Download

Prebuilt installers and `SHA256SUMS.txt` are published on **[Releases](https://github.com/icesword0760/VaneLock/releases/latest)**:

| Platform | Installer | Verification Status |
| :--- | :--- | :--- |
| **macOS Apple Silicon (M1–M4)** | `VaneLock_*_aarch64.dmg` | Previous releases have local-machine coverage. v0.3.0 firewall and packet-capture acceptance remains pending. |
| **macOS Intel** | `VaneLock_*_x64.dmg` | Previous release CI coverage. v0.3.0 real-machine acceptance remains pending. |
| **Windows 10 / 11 (x64)** | `VaneLock_*_x64-setup.exe` (recommended) or `*.msi` | Build/unit tests do not establish WFP leak protection. v0.3.0 real-machine acceptance remains pending. |

### First-Launch Notes

1. **macOS** (unsigned open-source build): after dragging `VaneLock.app` into `/Applications`, run once if Gatekeeper prompts:
   ```bash
   xattr -cr /Applications/VaneLock.app
   ```
2. **Windows**: run the installer (choose **More info → Run anyway** if SmartScreen prompts); start as administrator for on-demand WFP changes or approve service installation once through UAC.
3. Start Clash / Mihomo with TUN enabled, click the VaneLock dial to run a check, then click **Lock** to arm the seatbelt.

---

## Build from Source

Requires stable Rust & Cargo, Node.js 20+, `pnpm`, and [Tauri v2 prerequisites](https://v2.tauri.app/start/prerequisites/).

```bash
pnpm install
cargo test --workspace
pnpm tauri dev
```

Build a release installer locally:

```bash
pnpm tauri build
```

---

## Project Layout & Privacy

```text
VaneLock/
├── crates/vanelock-core/      Core engine: Mihomo discovery, 4-level probe, state machine, per-target stop-loss, local event log, IP profiler, browser audit, firewall drivers, drills
├── crates/vanelock-service/   Optional OS service entry point using the shared protocol and firewall drivers
├── src-tauri/                 Tauri v2 shell, adaptive menu bar / system tray, IPC commands & icons
├── src/                       React + TypeScript flat monitoring UI
├── docs/TECH_PLAN_V2.md       Architecture, 4-level evidence model & security invariants
└── .github/workflows/         Automated macOS (arm64 + x64) & Windows (x64) release pipeline
```

- **Protection limits** — OS rules restrict applications bypassing Clash, but permit explicit exceptions for Clash itself (and root TCP/UDP on macOS). They do not guarantee that traffic routed to `DIRECT` inside Clash is blocked. Existing sessions and rule coexistence need platform-specific acceptance.
- **Per-target stop-loss** — Only confirmed abnormal live connections may be closed automatically in Hardcore Lock. Static rule predictions and an IP-only probe change cannot authorize connection closure. Same-node IP changes receive an independent confirmation probe after approximately 1.5 seconds. Closing a connection happens after detection, and the client can reconnect. Continuous target isolation for unattended jobs remains outside this release.
- **Honest counts** — The action card separates close requests from connections confirmed absent after readback. An HTTP 200/204 alone does not prove closure. “Switched back, recheck” retains the baseline. Unlocking allows the user to adopt a new exit with a new lock.
- **Local event log** — `<app_data_dir>/events.log` uses a strict field allowlist with a bounded 200 KB rotating log budget and user-only Unix permissions (`0600`). It records timestamps with timezone, increasing sequence numbers, enum states/events/reasons, and anonymous target aliases. Raw or masked IPs, node/group names, custom names/domains, secrets, local paths, and raw errors are excluded. Logging failure does not stop protection.
- **Local-first data** — Preferences remain on disk. VaneLock has no telemetry or automatic diagnostic upload. Network probes and IP intelligence requests still contact their configured external services.

---

## FAQ

**Does disarming change my internet while Clash is still running?**
Disarming removes VaneLock’s OS protection and does not edit Clash configuration. If the firewall was blocking traffic or bound to an old TUN, removing it can restore connectivity and also removes that protection. Review the current firewall warning before proceeding.

**What if the dial turns amber ("Pending recheck") while locked?**
A single probe timeout can cause an amber warning while existing firewall rules remain installed. The warning alone cannot establish whether the internet works or whether the firewall is still valid. Read the firewall status for binding or verification problems, then recheck. Recovery on the same valid TUN does not reinstall the firewall or request administrator approval.

**Do I have to use Claude or Codex?**
Not at all. Built-in presets are just convenient starting points — you can add any custom domain or turn off all targets to use VaneLock purely as an OS-level Clash Kill-Switch.

---

## License

Released under the [MIT License](LICENSE).

---

If VaneLock saves you from an accidental IP leak, a ⭐ is appreciated.
