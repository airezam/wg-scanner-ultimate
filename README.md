<div align="center">

<img src="assets/banner.svg" alt="WG Scanner Ultimate v1.3 — Quantum Apex Rust Edition" width="100%" />

<br />

### 🌐 Language / انتخاب زبان
[![English](https://img.shields.io/badge/🇬🇧_English-Active-00e676?style=for-the-badge)](README.md)
&nbsp;
[![Persian](https://img.shields.io/badge/🇮🇷_فارسی_(Persian)-خواندن_به_فارسی-38bdf8?style=for-the-badge)](README.fa.md)

<br />

[![Latest Release](https://img.shields.io/github/v/release/airezam/wg-scanner-ultimate?style=for-the-badge&color=00e676&label=Release)](https://github.com/airezam/wg-scanner-ultimate/releases/latest)
[![Downloads](https://img.shields.io/github/downloads/airezam/wg-scanner-ultimate/total?style=for-the-badge&color=22d3ee&label=Downloads)](https://github.com/airezam/wg-scanner-ultimate/releases)
[![Stars](https://img.shields.io/github/stars/airezam/wg-scanner-ultimate?style=for-the-badge&color=fbbf24&label=Stars)](https://github.com/airezam/wg-scanner-ultimate/stargazers)
[![Rust](https://img.shields.io/badge/Core-100%25_Rust_%2B_Tokio-f97316?style=for-the-badge&logo=rust&logoColor=white)](https://www.rust-lang.org/)
[![Tauri v2](https://img.shields.io/badge/UI-Tauri_v2-38bdf8?style=for-the-badge&logo=tauri&logoColor=white)](https://v2.tauri.app/)
[![Portable Size](https://img.shields.io/badge/Portable_EXE-7.73_MB-a855f7?style=for-the-badge)](https://github.com/airezam/wg-scanner-ultimate/releases/latest/download/WGScannerUltimate_v1.3.exe)
[![License](https://img.shields.io/badge/License-MIT-22c55e?style=for-the-badge)](LICENSE)

<br />

[![Download Portable EXE](https://img.shields.io/badge/⬇️_DOWNLOAD_WGScannerUltimate__v1.3.exe_(7.73_MB)-00c853?style=for-the-badge&logo=windows&logoColor=white)](https://github.com/airezam/wg-scanner-ultimate/releases/latest/download/WGScannerUltimate_v1.3.exe)
&nbsp;
[![Live Showcase Website](https://img.shields.io/badge/🌐_LIVE_INTERACTIVE_WEBSITE-d9ab5c?style=for-the-badge&logo=githubpages&logoColor=05060a)](https://airezam.github.io/wg-scanner-ultimate/)

<br />

[![Telegram](https://img.shields.io/badge/Telegram-@airezvm-26A5E4?style=flat-square&logo=telegram&logoColor=white)](https://t.me/airezvm)
&nbsp;
[![Instagram](https://img.shields.io/badge/Instagram-@airezam-E4405F?style=flat-square&logo=instagram&logoColor=white)](https://instagram.com/airezam)
&nbsp;
[![GitHub](https://img.shields.io/badge/GitHub-@airezam-181717?style=flat-square&logo=github&logoColor=white)](https://github.com/airezam)

</div>

---

<div dir="rtl" align="right">

> **🇮🇷 نسخه فارسی راهنما آماده است!** برای مطالعه کامل امکانات، راهنمای نصب، کلیدهای میانبر و جزئیات به زبان فارسی روی [**README.fa.md**](README.fa.md) کلیک کنید.  
> **WG Scanner Ultimate v1.3** یک ابزار پرچمدار ۱۰۰٪ نوشته‌شده با **Rust + Tauri v2** (فقط `7.73 MB` پرتابل و بدون نیاز به نصب) برای اسکن رمزنگاری‌شده واقعی سرورهای **WireGuard / AmneziaWG / Cloudflare WARP**، تشخیص DPI و مدیریت مستقیم تانل با رابط کاربری **فارسی (RTL) و انگلیسی** است.

</div>

<img src="assets/gold-divider.svg" width="100%" alt="" />

## 💎 Quantum Apex at a Glance

<div align="center">
  <img src="assets/bento-grid.svg" alt="WG Scanner Ultimate Quantum Apex Highlights" width="96%" />
</div>

<img src="assets/gold-divider.svg" width="100%" alt="" />

## 🖥️ Cyber-SOC Dashboard Preview

<div align="center">
  <img src="assets/ui-showcase.svg" alt="WG Scanner Ultimate Cyber-SOC Glassmorphism Dashboard" width="96%" />
</div>

---

## 🚀 Why Quantum Apex (Rust + Tauri v2)?

Built from scratch in **100% Pure Rust** with `tokio` async multi-socket networking and a hardware-accelerated **Tauri v2 Cyber-SOC Glassmorphism UI** — replacing bulky interpreter bundles with a razor-sharp native Windows binary.

| Benchmark / Metric | Legacy Python + PySide6 | **WG Scanner Ultimate (Rust + Tauri v2)** |
| :--- | :---: | :---: |
| **Portable Single-File `.exe`** | `50.6 MB` | **`7.73 MB`** *(6.5× smaller!)* |
| **Cold Startup Time** | ~2.5–4.0s *(PyInstaller unpack)* | **`< 0.3s`** *(instant native boot)* |
| **Noise_IKpsk2 Cryptography** | Python wrapper | **Native `x25519-dalek` + `BLAKE2s` + `ChaCha20-Poly1305`** *(verified byte-for-byte vs OpenSSL)* |
| **Async UDP Pacing Engine** | Python `asyncio` | **Multi-Socket `tokio` + Deadline Pacing** *(bypasses Windows 15.6ms sleep quantization)* |
| **Zero-Clutter Guarantee** | `%APPDATA%` / `%TEMP%` | **Verified `0` files created beside `.exe`** *(DPAPI-encrypted secrets)* |
| **UI & Language Support** | Qt Desktop | **6 Themes (incl. Arctic Light + Lite Mode) • Full Persian RTL & English LTR • Mini Floating Widget** |

---

## 🧠 System Architecture

```mermaid
flowchart LR
    UI["Cyber-SOC UI (Tauri v2)\n6 Themes + Lite Mode • Mini HUD\nRadar • World Map • ISP Matrix"]
    IPC["80 Typed Tauri IPC Commands\nReal-Time Event Streams + CLI"]
    ENG["Pure-Rust Async Engine (Tokio)\n4x IPv4 + IPv6 UDP Sockets\nDeadline Pacing"]
    CRY["Noise_IKpsk2 & AmneziaWG 2.0\nX25519 • BLAKE2s • ChaCha20-Poly1305\nVerified / Cookie / Spoofed Forensics"]
    TUN["Direct Tunnel & Protection\n<100ms wg.exe Hot-Swap\nWindows Firewall Kill-Switch"]
    DIAG["DPI Forensics & DNS Suite\n10s Speed Curve • Auto-MTU\nConcurrent DoH/DoT & Anti-Sanction DNS"]
    EXP["Universal Importer & Exporters\nDrag & Drop • Telegram Extractor • WARP\nSing-box • Mihomo • Xray • MikroTik • OpenWrt"]

    UI <--> IPC
    IPC --> ENG
    ENG --> CRY
    IPC --> TUN
    IPC --> DIAG
    IPC --> EXP
```

---

## ✨ Feature Matrix

<table>
<tr>
<td width="50%" valign="top">

### 🔬 Cryptographic Scanner & Anti-DPI
- **Authentic `Noise_IKpsk2` Handshake**: Full X25519 + BLAKE2s + ChaCha20-Poly1305 Message-1 & cryptographic Message-2 MAC/tag verification (with per-server `PresharedKey` support).
- **Anti-Spoof Forensics**: Accurately separates **`✓ VERIFIED`** endpoints from **`⚠ COOKIE`** (overloaded) and **`✕ SPOOFED`** (DPI fake replies).
- **AmneziaWG 1.0 / 1.5 / 2.0**: Full `Jc`, `Jmin`, `Jmax`, `S1`, `S2`, `H1–H4`, `I1` CPS Packet Crafting (QUIC / DNS / HTTP3), **Shannon Entropy & Stealth Score (0–100)**, and **6-Profile AWG Auto-Tuner**.
- **Precision Telemetry**: IQR Trimmed Mean, RFC 3550 Jitter, P50/P95/P99, Burst Loss, ITU-T **MOS Score**, Gaming Readiness Badge, and Historical Trust %.
- **Smart Scan Modes & Complete Port Packs**: 16 universal default ports (`443, 80, 53, 123, 1194, 51820, 65142, 2408, 500, 4500, 1701, 2083, 4433, 8080, 8443, 5349`), 8 one-click Port Packs (Universal, Windscribe, Mullvad/Proton, Iran Anti-DPI, WARP Core 18, WARP Full 54, Discovery 36, Ultra Matrix 64), custom port range input (`51820-51825`), Neighbor `/24` Hunt, Stealth Anti-IDS Pacing, and Pause/Resume.

</td>
<td width="50%" valign="top">

### 🛡️ Tunnel Manager & Bulletproof Security
- **`<100ms` Live Hot-Swap (`wg.exe set`)**: Switch servers/ports instantaneously without tearing down your WireGuard Windows service (PSK-aware safe switching).
- **Windows Firewall Kill-Switch**: Mathematically subtracts your active WireGuard endpoint IP and LAN CIDRs from outbound block rules — zero IP leaks, auto-disarms cleanly on exit.
- **Process-Aware Watchdog Safe Mode**: Protects active games, calls, or meetings from disruptive auto-reconnects.
- **100% Zero-Clutter Storage**: Never writes a single file beside the `.exe`. Settings & history stay cleanly inside `%APPDATA%\WGScannerUltimate` with **Windows DPAPI** secret protection; temp files auto-clean from `%TEMP%\WGScannerUltimate`.
- **Encrypted `.wgvault` Backups**: Portable ChaCha20-Poly1305 + PBKDF2-SHA256 (200,000 iterations) vault export/import.

</td>
</tr>
<tr>
<td width="50%" valign="top">

### 🧪 Network Forensics, Gaming & DNS
- **DPI Fingerprint Analyzer + 1-Click Auto-Fix**: Detects WireGuard header filtering, UDP 53 blocks, and optimal Path MTU.
- **10s Live Speed Curve**: Spots 3-second ISP DPI throttling traps and 10KB-drop stalls in real time.
- **Concurrent DNS Benchmark + Adapter Switcher**: Benchmarks Anti-Sanction DNS (Shecan, Electro, Radar, 403, Begzar, Cloudflare, Quad9) & DoH/DoT concurrently and applies to your Windows Wi-Fi/Ethernet adapter in 1 click.
- **Esports & Route Suite**: Game Route Profiler (Valorant, CS2, Warzone, Dota 2, LoL, Fortnite, Apex, PUBG), Bufferbloat (`A+..F`), Packet Policing (`64/512/1280B`), TLS MTU Sanity, IPv6 Leak Check, Visual Traceroute Bottleneck Chart, Live Parallel Duel Oscilloscope, and 30s Continuous Soak Test.

</td>
<td width="50%" valign="top">

### 📦 Universal Importer & Exporter Studio
- **Zero-Friction Importer**: Native Drag & Drop for folders, `.zip` bundles, `.conf` files, **QR Code Screenshots (`.png/.jpg/.webp`)**, `wireguard://` & **AmneziaVPN `vpn://`** URIs, **Messy Persian Telegram Post Extractor**, **Subscription URL Manager**, CIDR ranges, **1-Click Cloudflare WARP Registration**, and **Account Key Auditor**.
- **Every Modern Client Supported**:
  - Standard WireGuard / AmneziaWG `.conf` (with **Smart File Renamer**, **Dead Config Cleaner**, and **Clean IP Injector**)
  - **AmneziaVPN (`vpn://`)**, **Hiddify Next JSON**, and **NekoBox / v2rayNG** (with instant QR codes!)
  - **Sing-box JSON** *(with Multi-Hop WG→WARP & WARP-in-WARP)*
  - **Clash Meta / Mihomo YAML** *(with WARP `reserved` + `dialer-proxy`)*
  - **Xray / v2rayN JSON**
  - **MikroTik RouterOS v7** *(REST/SSH Push + 1-Click Rollback + Netwatch Failover)* & **OpenWrt UCI**
- **Automation, Analytics & Power Tools**: **In-App SHA-256 Auto-Updater**, **One-Click Smart Connect**, **Real In-Tunnel Top-3 Speed Benchmark**, **Per-Server History Charts (`💎 Consistent` badge)**, **Side-by-Side ISP Comparison Matrix**, **Always-On-Top Mini Widget**, **Global Hotkey (`Ctrl+Alt+W`)**, **Windows Send-To & `.conf` Association**, **Tray Monitor + Windows Toasts**, **Scheduled Auto-Scan**, **Ready-to-Post Telegram Summary**, and **Headless CLI Mode (`--scan --export --json`)**.

</td>
</tr>
</table>

---

## ⌨️ Power-User Keyboard Shortcuts

| Shortcut | Action |
| :---: | :--- |
| `Ctrl + Alt + W` | **Global Hotkey** — Smart Connect / Disconnect from anywhere in Windows |
| `Ctrl + K` | Open **Command Palette** (instant access to every tool & theme) |
| `Ctrl + Enter` | **Connect / Hot-Swap** selected server |
| `Ctrl + Q` | Show **Mobile QR Code** for selected server |
| `Ctrl + P` | Toggle **Privacy / Streamer Mode** (masks IPs & PrivateKeys) |
| `Shift + Esc` | **Emergency Panic Disconnect** (stops scan, disconnects, clears clipboard, hides window) |
| `Space` | **Pause / Resume** active scan |
| `Ctrl + / -` | Adjust table font size |

---

## ⬇️ Download & Verification

Download the standalone portable Windows executable — **no installer, no Python, no external DLLs**:

1. Download [**`WGScannerUltimate_v1.3.exe`**](https://github.com/airezam/wg-scanner-ultimate/releases/latest/download/WGScannerUltimate_v1.3.exe) (`7.73 MB`)
2. Verify cryptographic integrity in PowerShell:
   ```powershell
   Get-FileHash .\WGScannerUltimate_v1.3.exe -Algorithm SHA256
   ```
   Expected **SHA-256**:
   ```text
   1F822D7599A1296B1CF287E06691DD0B60BC43F1C878EC787BD8EF19E7FCAF6E
   ```

<details>
<summary><b>🛡️ Note about Windows SmartScreen / Windows Defender (False Positives)</b></summary>

Because `WGScannerUltimate_v1.0.exe` is an independent, open-source, unsigned Windows binary that sends high-rate UDP WireGuard handshakes and interacts with `wireguard.exe` / `netsh`, Windows SmartScreen or Defender may show a generic warning on first launch.

- Every line of source code is **100% open-source** in this repository and compiled transparently via [GitHub Actions](.github/workflows/release.yml).
- You can verify the SHA-256 hash above or build the `.exe` yourself from source in 2 commands below.
- If Defender quarantines the binary, restore/allow it in **Windows Security → Protection History** or add its folder to **Exclusions**.

</details>

---

## 🛠️ Build From Source (Windows)

**Prerequisites:** [Rust Toolchain](https://rustup.rs/) + [Visual Studio 2022 C++ Build Tools](https://visualstudio.microsoft.com/visual-cpp-build-tools/) (Windows 10/11 WebView2 is built-in).

```powershell
git clone https://github.com/airezam/wg-scanner-ultimate.git
cd wg-scanner-ultimate\src-tauri
cargo test
cargo build --release
```

Output standalone binary: `src-tauri\target\release\wg-scanner-ultimate.exe`

<img src="assets/gold-divider.svg" width="100%" alt="" />

<div align="center">

<a href="https://github.com/airezam">
  <img src="assets/footer.svg" alt="Alireza Derakhshani — @airezvm" width="100%" />
</a>

<br />

[![Telegram](https://img.shields.io/badge/Telegram-@airezvm-26A5E4?style=for-the-badge&logo=telegram&logoColor=white)](https://t.me/airezvm)
&nbsp;
[![Instagram](https://img.shields.io/badge/Instagram-@airezam-E4405F?style=for-the-badge&logo=instagram&logoColor=white)](https://instagram.com/airezam)
&nbsp;
[![GitHub](https://img.shields.io/badge/GitHub-@airezam-181717?style=for-the-badge&logo=github&logoColor=white)](https://github.com/airezam)
&nbsp;
[![Website](https://img.shields.io/badge/Website-Live_Showcase-d9ab5c?style=for-the-badge)](https://airezam.github.io/wg-scanner-ultimate/)

<br />

⭐ **If you find this project useful, please give it a Star on GitHub!**

</div>
