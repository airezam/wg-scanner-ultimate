<div align="center">

# ⚡ WG Scanner Ultimate v1.0 — Quantum Apex (Rust Edition)

**100% Pure-Rust Async UDP WireGuard / AmneziaWG / Cloudflare WARP Scanner, DPI Analyzer, Tunnel Manager & Cyber-SOC Dashboard for Windows**

[![Version](https://img.shields.io/badge/version-1.0.0-00e5a0?style=for-the-badge)](https://github.com/airezam)
[![Engine](https://img.shields.io/badge/Core-100%25%20Pure%20Rust%20%2B%20Tokio-f97316?style=for-the-badge&logo=rust&logoColor=white)](https://www.rust-lang.org/)
[![UI](https://img.shields.io/badge/UI-Tauri%20v2%20Cyber--SOC-38bdf8?style=for-the-badge&logo=tauri&logoColor=white)](https://v2.tauri.app/)
[![Portable Size](https://img.shields.io/badge/Portable%20EXE-6.76%20MB-a855f7?style=for-the-badge)](#download--release-verification)
[![License](https://img.shields.io/badge/License-MIT-22c55e?style=for-the-badge)](LICENSE)

[![Telegram](https://img.shields.io/badge/Telegram-@airezvm-26A5E4?style=for-the-badge&logo=telegram&logoColor=white)](https://t.me/airezvm)
[![Instagram](https://img.shields.io/badge/Instagram-@airezam-E4405F?style=for-the-badge&logo=instagram&logoColor=white)](https://instagram.com/airezam)
[![GitHub](https://img.shields.io/badge/GitHub-@airezam-181717?style=for-the-badge&logo=github&logoColor=white)](https://github.com/airezam)

> **made with ❤️ by [Alireza Derakhshani (@airezvm)](https://t.me/airezvm)**

</div>

---

## 🔥 Why Rust + Tauri v2? (Quantum Apex Architecture)

| Metric | Legacy Python + PySide6 | **Rust + Tauri v2 (Quantum Apex)** |
| :--- | :---: | :---: |
| **Single Portable `.exe` Size** | `50.6 MB` | **`6.76 MB`** *(7.5× smaller!)* |
| **Async UDP Handshake Engine** | Python `asyncio` | **Native `tokio` Multi-Socket Rust** |
| **Noise_IKpsk2 Cryptography** | Python + PyNaCl wrapper | **Zero-Overhead `x25519-dalek` + `BLAKE2s` + `ChaCha20-Poly1305`** |
| **Cold Startup Speed** | ~2.5–4s (PyInstaller unpack) | **Instant (<0.3s, zero unpack!)** |
| **RAM Footprint** | ~120–180 MB | **Ultra-Low Native Footprint** |
| **Zero-Clutter Guarantee** | ✅ `%APPDATA%` / `%TEMP%` | ✅ **Verified 0 files beside `.exe`** |

---

## ✨ Key Capabilities (امکانات کلیدی)

### 1. 🔬 Pure-Rust Cryptographic WireGuard & AmneziaWG Scanner
- **Authentic `Noise_IKpsk2` Handshake Verification**: Real X25519 + BLAKE2s + ChaCha20-Poly1305 Message-1 initiation & cryptographic Message-2 MAC/tag verification (with per-server `PresharedKey` support) to separate **`✓ VERIFIED`** servers from **`⚠ COOKIE`** (overloaded) and **`✕ SPOOFED`** (DPI fake replies).
- **AmneziaWG 1.0 / 1.5 / 2.0 Full Support**: `Jc`, `Jmin`, `Jmax`, `S1`, `S2`, `H1–H4`, `I1` CPS Packet Crafting (QUIC / DNS / HTTP3 presets), real-time **Shannon Entropy & Stealth Score (0–100)** analyzer, and **6-Profile AWG Auto-Tuner**.
- **Precision Telemetry & Ranking**: IQR Trimmed Mean, RFC 3550 Jitter, P50/P95/P99, Burst Loss, ITU-T **MOS Score**, Gaming Readiness Badge, and Historical Trust %.
- **Multi-Port & Smart Scanning**: Default ports include `443, 80, 53, 123, 1194, 51820, 65142`, plus Discovery, Deep 32-Port Matrix, Native Endpoint Ports, Smart 2-Stage CIDR/WARP Scanner, Neighbor `/24` Scanner, Stealth Anti-IDS Pacing, Adaptive Backoff, and Live Pause/Resume.

### 2. 🛡️ Direct Tunnel Manager & Bulletproof Windows Protection
- **`<100ms` Live Hot-Swap (`wg.exe set`)**: Switch between servers/ports instantly without tearing down the WireGuard Windows service (with automatic PSK-aware safe switching).
- **Bulletproof Windows Firewall Kill-Switch**: Subtracts the active WireGuard endpoint IP and LAN CIDRs from outbound IPv4 block rules so Windows Firewall's *Block-overrides-Allow* architecture never drops your active tunnel while blocking 100% of leaks.
- **Process-Aware Watchdog Safe Mode**: Protects active games/calls/meetings from unwanted automatic reconnects.
- **Zero-Clutter Architecture**: Never writes any config, database, or temp file next to the `.exe`. Settings & history live cleanly in `%APPDATA%\WGScannerUltimate` (with Windows DPAPI secret encryption), temporary tunnel files in `%TEMP%\WGScannerUltimate`, and encrypted `.wgvault` backups use ChaCha20-Poly1305 + PBKDF2-SHA256 (200,000 iterations).

### 3. 🧪 Deep Network & DPI Forensics Suite
- **DPI Fingerprint Analyzer + 1-Click Auto-Fix**
- **10s Live Speed Curve** (detects 3-second ISP DPI throttling traps) + Full Download/Upload/Cloudflare Colo Probe
- **Auto-MTU Binary Search**, **Packet Size Policing (64/512/1280B)**, **TLS MTU Sanity**, **Dual-Stack IPv4/IPv6 & IPv6 Leak Check**, **Bufferbloat Grade (A+..F)**
- **DoH / DoT Benchmark** + **Anti-Sanction DNS Benchmark & 1-Click Windows Adapter Switcher** (Shecan, Electro, Radar, 403, Begzar, Cloudflare, Quad9)
- **Game Route Profiler** (Valorant, CS2, Warzone, Dota 2, LoL, Fortnite, Apex, PUBG), **Visual Hop-by-Hop Traceroute Bottleneck Chart**, **AI/Gaming/Social/Dev Readiness Matrix**, **Live Parallel Duel Oscilloscope**, and **30s Continuous Soak Test**.

### 4. 📦 Smart Importer & Universal Exporter Studio
- **Zero-Friction Importer**: Native Drag & Drop anywhere on the window for folders, `.zip` packs, `.conf` files, `wireguard://` URIs, **Messy Persian Telegram Post Extractor**, Subscription URLs (Base64/plain), IPv4/IPv6 CIDRs, **1-Click Cloudflare WARP Registration**, and **Account Key Expiration Auditor**.
- **Multi-Client Exporters**: Standard `.conf`, `wireguard://`, **Sing-box JSON** (with Multi-Hop WG→WARP & WARP-in-WARP), **Clash/Mihomo YAML**, **Xray/v2rayN JSON**, **MikroTik REST/SSH Push + 1-Click Rollback + Netwatch Failover**, **OpenWrt UCI**, Diverse Anti-SPOF Failover Packs, LAN/Iran Split-Tunnel Bypass, Domain→CIDR Resolver, and **60s Tokenized LAN Wi-Fi Quick Share**.
- **Visual Studio & Cyber-SOC UI**: Full **Persian RTL & English LTR**, 5 Neon Glassmorphism Themes, 60fps Canvas Radar, Interactive World Latency Map, 24h Port Heatmap, Telegram Share Card PNG, Multi-QR Pack Sheet, ISP Daily Report Card PNG, Command Palette (`Ctrl+K`), Privacy Mode (`Ctrl+P`), and Panic Disconnect (`Shift+Esc`).

---

## 📦 Download & Release Verification

Download the standalone portable executable **`WGScannerUltimate_v1.0.exe`** (no installer, no Python, no external DLLs — runs natively on Windows 10/11 with built-in WebView2):

- **File**: `WGScannerUltimate_v1.0.exe`
- **Size**: `6.76 MB` (`7,093,248 bytes`)
- **SHA-256**: `CB33FBABB59E52ABC776D9C2BC86AC01BA87D732E114224996CCE7B495953744`

Verify integrity in PowerShell:
```powershell
Get-FileHash .\WGScannerUltimate_v1.0.exe -Algorithm SHA256
```

---

## 🛠️ Build From Source (Windows)

### Prerequisites
- [Rust Toolchain](https://rustup.rs/) (`cargo` / `rustc` stable)
- [Visual Studio 2022 C++ Build Tools](https://visualstudio.microsoft.com/visual-cpp-build-tools/) (Desktop development with C++)
- Windows 10/11 (WebView2 runtime is pre-installed on Windows 11 and modern Windows 10)

### Test & Build
```powershell
cd src-tauri
cargo test
cargo build --release
```
The optimized standalone portable executable is produced at:
```text
src-tauri\target\release\wg-scanner-ultimate.exe
```

---

## 👨‍💻 Developer & Connect (سازنده)

<div align="center">

**Alireza Derakhshani** — *Creator & Lead Developer*

[![Telegram](https://img.shields.io/badge/Telegram-@airezvm-26A5E4?style=flat-square&logo=telegram&logoColor=white)](https://t.me/airezvm)
[![Instagram](https://img.shields.io/badge/Instagram-@airezam-E4405F?style=flat-square&logo=instagram&logoColor=white)](https://instagram.com/airezam)
[![GitHub](https://img.shields.io/badge/GitHub-@airezam-181717?style=flat-square&logo=github&logoColor=white)](https://github.com/airezam)

*made with ❤️ by [@airezvm](https://t.me/airezvm)*

</div>

---

## 📜 License

Released under the [MIT License](LICENSE).
