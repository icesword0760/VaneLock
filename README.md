<div align="center">

# VaneLock

**Pin your proxy exit. Verify every route before you trust it.**

Open-source local **Proxy Health Monitor & OS-Level Kill-Switch** for macOS and Windows.

**English** · [简体中文](README.zh-CN.md) · [Downloads](https://github.com/icesword0760/VaneLock/releases) · [Issues](https://github.com/icesword0760/VaneLock/issues)

[![License: MIT](https://img.shields.io/badge/License-MIT-059669.svg)](LICENSE)
[![Platform](https://img.shields.io/badge/Platform-macOS%20%7C%20Windows-101c36.svg)](#download)
[![Tauri v2](https://img.shields.io/badge/Built%20with-Tauri%20v2%20%2B%20Rust-101c36.svg)](#development--build)

</div>

---

## Why VaneLock?

When you rely on a local proxy (Clash / Mihomo) for AI coding tools, cross-border workflows, or fixed-exit automation, **the real headache isn't when the proxy goes down — it's when you don't realize it went down**:

- Clash auto-updates, crashes, or drops its TUN interface for a few seconds after sleep/wake, and background clients silently fall back to your real home IP.
- Split-routing rules look fine on paper, yet a related domain or helper process is quietly hitting `DIRECT`.
- Browser WebRTC, QUIC, or DoH leaks around your proxy over UDP while everything else appears green.

**VaneLock** is a free, lightweight Tauri v2 + Rust desktop companion built to act like a **seatbelt for your local proxy** — completely invisible while things run smoothly, and ready to cut outbound traffic at the OS firewall level the instant your proxy drops.

## What It Does (Without Touching Your Config)

- **100% Read-Only on Clash / Mihomo**: Auto-discovers your running Mihomo Unix socket or loopback controller. Never edits your YAML/JS configs and never asks for proxy passwords.
- **Non-Invasive OS-Level Kill-Switch**:
  - **macOS (`pf` independent anchor `com.vanelock`)**: Binds precisely to your active Clash TUN interface (`utunX`) and LAN, blocking all other outbound IPv4/IPv6 if Clash dies. Leaves existing system rules untouched and includes crash recovery + offline rescue commands.
  - **Windows (`WFP` independent Provider & Sublayer)**: Built on Windows Filtering Platform without disabling or modifying existing Windows Firewall rules.
- **Built-In 3-Step Leak-Proof Drill**: Don't take a green badge on faith — inspect live kernel rules, pause TUN to run real non-proxied IPv4/IPv6/DNS leak probes, and verify zero-residue disarming.
- **Honest 4-Level Multi-Target Evidence**: Clearly separates direct target-side IP echoes (`Grade A`), live `/connections` proxy-chain confirmation (`Grade B`, including route-only targets), and static rule inference (`Grade C`). Supports presets (`Claude`, `OpenAI / Codex`, `Google / Antigravity`), custom domains, per-target policies (*Strict Residential* vs *Region Compliant*), and `0-target` Kill-Switch-Only mode.
- **Multi-Browser Leak Audit & Pure-IP Risk Profiler**: Audits active or user-guarded browsers (Chrome, Edge, Brave, Arc, Vivaldi, Chromium, Firefox, Safari) for WebRTC / QUIC / DoH hardening plus Clash UDP blocking rules, alongside multi-source HTTPS IP intelligence (`ipquery.io`, `ipwho.is`, RDAP, RIPEstat).
- **Menu Bar / System Tray**: Adaptive macOS monochrome menu bar icon and Windows tray icon with live lock/firewall status.

## Download

Grab pre-built installers from **[GitHub Releases](https://github.com/icesword0760/VaneLock/releases)**:

| Platform | Installer | Status |
| :--- | :--- | :--- |
| **macOS Apple Silicon (M1–M4)** | `VaneLock_*_aarch64.dmg` | Real-machine verified (probe, `pf` lock, kernel verification, crash recovery) |
| **macOS Intel** | `VaneLock_*_x64.dmg` | CI build verified |
| **Windows 10 / 11 (x64)** | `VaneLock_*_x64-setup.exe` (recommended) or `*.msi` | CI build & unit-tested; real-machine Windows feedback welcome |

- **macOS** (unsigned open-source build): after dragging `VaneLock.app` to `/Applications`, run once if Gatekeeper prompts:
  ```bash
  xattr -cr /Applications/VaneLock.app
  ```
- **Windows**: run `*-setup.exe` (or `.msi`); administrator UAC elevation is required when arming the WFP Kill-Switch.

## Development & Build

### Prerequisites
- [Rust](https://rustup.rs/) (stable)
- [Node.js](https://nodejs.org/) 20+ & [pnpm](https://pnpm.io/)
- Tauri v2 platform prerequisites ([guide](https://v2.tauri.app/start/prerequisites/))

### Run & Build
```bash
pnpm install
cargo test --workspace
pnpm tauri dev
```

Build a release bundle locally:
```bash
pnpm tauri build
```

## Architecture & Feedback
- Architecture, 4-level evidence model, and state-machine invariants: [docs/TECH_PLAN_V2.md](docs/TECH_PLAN_V2.md)
- If VaneLock saves you from an accidental IP leak, a Star helps other developers discover it. Bug reports, Windows real-machine feedback, and PRs are always welcome in [Issues](https://github.com/icesword0760/VaneLock/issues).
- License: [MIT](LICENSE)
