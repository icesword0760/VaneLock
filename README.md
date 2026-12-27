<p align="center">
  <img src="src-tauri/icons/icon.png" width="128" alt="VaneLock logo">
</p>

<h1 align="center">VaneLock</h1>

<p align="center">
  <strong>A seatbelt for your local proxy — pin your exit, verify every route, block leaks at the OS level</strong><br>
  Built with Tauri v2 + Rust for macOS and Windows. 100% read-only on Clash / Mihomo —<br>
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
  <a href="#os-level-kill-switch-without-touching-existing-rules">Kill-Switch</a> ·
  <a href="#built-in-3-step-leak-proof-drill">3-Step Drill</a> ·
  <a href="#4-level-multi-target-evidence--ip-profiler">Multi-Target &amp; IP</a> ·
  <a href="#download">Download</a> ·
  <a href="#build-from-source">Build</a> ·
  <a href="#faq">FAQ</a> ·
  <a href="README.zh-CN.md">简体中文</a>
</p>

<br>

VaneLock is a lightweight open-source desktop **Proxy Health Monitor & Kill-Switch** (3–5 MB installers for macOS and Windows) built for AI coding tools, cross-border workflows, and fixed-exit pipelines running Clash / Mihomo. It never replaces your proxy client and never edits a single line of your Clash config — it verifies your exit and leak posture before you lock, watches for route drift while locked, and cuts non-TUN outbound traffic at the OS firewall level the moment Clash drops.

> **Status**: Active open-source release. Prebuilt macOS & Windows installers are on [Releases](https://github.com/icesword0760/VaneLock/releases/latest).
>
> **v0.1.0 Highlights**: macOS `pf` independent anchor (`com.vanelock`) & Windows `WFP` independent sublayer Kill-Switch, 3-step real leak-proof drill, offline rescue commands, multi-target presets (`Claude`, `OpenAI / Codex`, `Google / Antigravity`) + custom domains, per-target policies (*Strict Residential* vs *Region Compliant*), multi-browser WebRTC/QUIC/DoH + Clash UDP leak audit, multi-source HTTPS IP profiler, and adaptive menu bar / system tray icon.
>
> **Feedback**: Open an issue on [GitHub Issues](https://github.com/icesword0760/VaneLock/issues) (real-machine Windows WFP feedback is especially welcome).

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

### 100% Read-Only on Clash / Mihomo

- Auto-discovers your running Mihomo controller (supports Clash Verge Rev Service Mode Unix sockets as well as loopback HTTP controllers).
- **Never modifies your Clash YAML/JS files and never asks for proxy passwords or subscription URLs.**
- Local-first by design: zero accounts, zero telemetry, zero cloud uploads.

### OS-Level Kill-Switch Without Touching Existing Rules

| Platform | Driver | Safety & Cleanup |
| :--- | :--- | :--- |
| **macOS** (Apple Silicon & Intel) | Independent `pf` anchor (`com.vanelock`) | Binds strictly to your active Clash TUN device (e.g. `utun4`) and LAN, blocking all other outbound IPv4/IPv6; preserves existing rules and detects residual rules after an unexpected crash |
| **Windows 10/11** (x64) | Native **WFP** (Windows Filtering Platform) Provider & Sublayer | **Never modifies or disables existing Windows Firewall rules**; disarming removes only VaneLock's own sublayer with zero residue |

- Choose between **Restore network on reboot** or **Keep protection on reboot**;
- Always includes one-click copyable **offline rescue commands** so you can never lock yourself out of the network.

### Built-In 3-Step Leak-Proof Drill

Verify your Kill-Switch with real packets instead of trusting a badge:

1. **Kernel Rule Verification**: Reads back actual rules loaded in the OS firewall kernel.
2. **Real Leak Probe After Pausing TUN**: Pause Clash TUN and fire live IPv4, IPv6, and DNS probes to confirm every packet is dropped.
3. **Disarm & Zero-Residue Verification**: Removes VaneLock rules and reads back the kernel state to confirm zero leftover rules.

### 4-Level Multi-Target Evidence & IP Profiler

- **Honest evidence grades**: Separates direct target-side IP echoes (`Grade A`), live `/connections` proxy-chain confirmation (`Grade B`, including route-only apps), and static rule inference (`Grade C`) — never fakes an IP it didn't measure.
- **Flexible per-target policies**: Presets for Claude, OpenAI / Codex, and Google / Antigravity plus arbitrary custom domains, each switchable between *Strict Residential* and *Region Compliant* — or disable all targets for **Kill-Switch-Only mode**.
- **Multi-Browser Leak Audit & Pure-IP Profiler**: Audits active or guarded browsers (Chrome, Edge, Brave, Arc, Vivaldi, Chromium, Firefox, Safari) for WebRTC / QUIC / DoH hardening plus Clash UDP blocking rules, paired with multi-source HTTPS IP intelligence (`ipquery.io`, `ipwho.is`, RDAP, RIPEstat).

---

## Download

Prebuilt installers and `SHA256SUMS.txt` are published on **[Releases](https://github.com/icesword0760/VaneLock/releases/latest)**:

| Platform | Installer | Verification Status |
| :--- | :--- | :--- |
| **macOS Apple Silicon (M1–M4)** | `VaneLock_*_aarch64.dmg` | Real-machine verified (probe, `pf` lock, kernel verification, crash recovery) |
| **macOS Intel** | `VaneLock_*_x64.dmg` | CI build verified |
| **Windows 10 / 11 (x64)** | `VaneLock_*_x64-setup.exe` (recommended) or `*.msi` | CI build & 51 unit tests passing; real-machine feedback welcome |

### First-Launch Notes

1. **macOS** (unsigned open-source build): after dragging `VaneLock.app` into `/Applications`, run once if Gatekeeper prompts:
   ```bash
   xattr -cr /Applications/VaneLock.app
   ```
2. **Windows**: run the installer (choose **More info → Run anyway** if SmartScreen prompts); administrator UAC elevation is required when arming the WFP Kill-Switch.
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
├── crates/vanelock-core/      Core engine: read-only Mihomo discovery, 4-level probe, state machine, IP profiler, browser audit, macOS pf & Windows WFP drivers, leak drills
├── src-tauri/                 Tauri v2 shell, adaptive menu bar / system tray, IPC commands & icons
├── src/                       React + TypeScript flat monitoring UI
├── docs/TECH_PLAN_V2.md       Architecture, 4-level evidence model & security invariants
└── .github/workflows/         Automated macOS (arm64 + x64) & Windows (x64) release pipeline
```

- **Honest scope**: VaneLock is a general-purpose **Proxy Health & Kill-Switch** tool. Because it never modifies your Clash config, node-switch detection is live monitoring + circuit-breaking, while the OS firewall strictly blocks accidental non-TUN direct leaks.
- **Local-first data**: Preferences stay strictly on disk; no proxy node names, subscriptions, or local paths ever leave your machine.

---

## FAQ

**Does disarming change my internet while Clash is still running?**
No. While Clash stays up unchanged, traffic behaves identically — disarming never alters Clash or disconnects active sessions. Keeping it locked is simply wearing a seatbelt in case Clash crashes, restarts, or drops TUN.

**What if the dial turns amber ("Pending recheck") while locked?**
Your connection and Kill-Switch are **not** disrupted as long as the firewall pill stays green. It usually means a single background IP re-probe timed out over a residential proxy — click the dial to recheck or wait for the next automatic 2-minute cycle.

**Do I have to use Claude or Codex?**
Not at all. Built-in presets are just convenient starting points — you can add any custom domain or turn off all targets to use VaneLock purely as an OS-level Clash Kill-Switch.

---

## License

Released under the [MIT License](LICENSE).

---

If VaneLock saves you from an accidental IP leak, a ⭐ is appreciated.
