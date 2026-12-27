# VaneLock

**Pin your proxy exit. Verify every route before you trust it.**  
开源本地代理健康监控与底层防裸连工具（Proxy Health & Kill-Switch）

[![License: MIT](https://img.shields.io/badge/License-MIT-emerald.svg)](LICENSE)
[![Platform](https://img.shields.io/badge/Platform-macOS%20%7C%20Windows-101c36.svg)](#platform-support)

VaneLock is a lightweight desktop **Proxy Health & Kill-Switch** monitor built with **Tauri v2 + Rust** for developers, cross-border workflows, AI coding tools, and scraping pipelines running Clash / Mihomo (Clash Verge Rev, Mihomo Party, etc.).

## Core Capabilities

- **100% Read-Only on Clash / Mihomo**: Dynamically discovers your running Mihomo Unix socket or loopback controller; never modifies your Clash YAML/JS files and never asks for proxy passwords.
- **OS-Level Kill-Switch (Hardcore Lock)**:
  - **macOS (`pf` independent anchor `com.vanelock`)**: Binds to your active Clash TUN interface (`utunX`), blocks non-TUN outbound IPv4/IPv6 if Clash crashes or restarts, preserves existing system rules, and supports crash recovery + offline rescue commands.
  - **Windows (`WFP` independent Provider & Sublayer)**: Uses Windows Filtering Platform without modifying or disabling existing Windows Firewall rules.
- **Built-In 3-Step Leak-Proof Drill**: Verify kernel firewall rules live, run real non-proxied IPv4/IPv6/DNS leak probes after pausing TUN, and confirm zero-residue rule cleanup.
- **Honest 4-Level Multi-Target Routing Evidence**: Separates real target-side IP echoes (`Grade A`), live `/connections` proxy-chain confirmation (`Grade B`, including route-only targets), static rule inference (`Grade C`), and unmeasured states — supports presets (`Claude`, `OpenAI / Codex`, `Google / Antigravity`), custom domains, and `0-target` Kill-Switch-Only mode.
- **Per-Target Policy & Pure-IP Risk Profiler**: Switch each target between *Strict Residential* (`严格住宅`) and *Region Compliant* (`地区合规`), backed by multi-source HTTPS IP intelligence (`ipquery.io`, `ipwho.is`, RDAP, RIPEstat).
- **Multi-Browser & UDP Leak Audit**: Audits active or user-guarded browsers (Chrome, Edge, Brave, Arc, Vivaldi, Chromium, Firefox, Safari) for WebRTC / QUIC / DoH hardening alongside Clash UDP/QUIC/STUN/DoT blocking rules.
- **Menu Bar / System Tray**: Adaptive monochrome macOS menu bar icon & Windows system tray with live protection status.

## Download / 安装包下载

Download pre-built **macOS (Apple Silicon & Intel `.dmg`)** and **Windows (`.exe` / `.msi`)** installers from **[GitHub Releases](https://github.com/icesword0760/VaneLock/releases)**.

- **macOS** (unsigned open-source build): after dragging `VaneLock.app` into `/Applications`, run `xattr -cr /Applications/VaneLock.app` once if Gatekeeper warns.
- **Windows**: run the `*-setup.exe` (or `.msi`) installer; administrator UAC elevation is required when arming the WFP Kill-Switch.

## Platform Support

| Platform | Kill-Switch Driver | Status |
| :--- | :--- | :--- |
| **macOS** (Apple Silicon / Intel) | Native `pf` independent anchor (`com.vanelock`) | Real-machine verified (probe, lock, kernel rule verification, crash recovery) |
| **Windows 10/11** (x64) | Native Windows Filtering Platform (`WFP`) independent sublayer | Cross-compiled & unit-tested; physical Windows machine verification welcome |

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

Build desktop bundle:
```bash
pnpm tauri build
```

## Architecture & Docs
- [docs/TECH_PLAN_V2.md](docs/TECH_PLAN_V2.md) — Architecture, 4-level evidence model, immutable state machine, and security invariants.

## Repository
- GitHub: https://github.com/icesword0760/VaneLock
- License: [MIT](LICENSE)
