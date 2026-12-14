# Changelog

## [1.1.0] — Multi-File Drag & Drop Instant Scan + Complete Port Packs
### Added
- **Multi-File Drag & Drop Instant Auto-Scan**: Drag 1 or multiple `.conf` files, `.zip` bundles, or folders anywhere onto the app window — automatically merges & deduplicates servers, clears non-matching country filters, switches to the Scanner tab, starts scanning immediately, and displays the winning server result.
- **Cyber-SOC Frosted Glass Drop Overlay**: Bilingual EN/FA neon drop overlay while dragging files over the window.
- **Complete Port Lists & 8 One-Click Port Packs**: Expanded defaults to 16 universal ports (`51820` included), 36-port Discovery, 54 official Cloudflare WARP ports, 64-port Ultra Deep Matrix, and custom port range syntax (`51820-51825`).

## [1.0.0] — Quantum Apex (Rust + Tauri v2)
### Added
- **100% Pure-Rust Async UDP Scanner (`tokio`)**: Multi-socket IPv4 + IPv6 scanning with Deadline Pacing, Stealth Anti-IDS Pacing, Adaptive Backoff, Pause/Resume, 18-Port Discovery, 32-Port Matrix, Smart 2-Stage CIDR/WARP Scanner, and Neighbor `/24` Hunt.
- **Authentic `Noise_IKpsk2` Verification**: Native `x25519-dalek` + `BLAKE2s` + `ChaCha20-Poly1305` verification with per-server `PresharedKey` support and `VERIFIED / COOKIE / SPOOFED` forensics (cross-checked byte-for-byte against OpenSSL).
- **AmneziaWG 1.0 / 1.5 / 2.0**: Full `Jc/Jmin/Jmax/S1/S2/H1-H4/I1` CPS Packet Crafting, Shannon Entropy & Stealth Analyzer, and 6-Profile AWG Auto-Tuner.
- **Direct Tunnel & Protection**: `<100ms` Live Hot-Swap (`wg.exe set`), Windows Firewall Kill-Switch (with IPv4 endpoint/LAN subtraction and automatic disarm on exit), Process-Aware Watchdog Safe Mode, Windows DPAPI secret encryption, and `.wgvault` encrypted backups.
- **DPI Forensics, Gaming & DNS Suite**: DPI Fingerprinter + Auto-Fix, 10s Speed Curve, Auto-MTU, Packet Policing, Bufferbloat (`A+..F`), Concurrent DoH/DoT & Anti-Sanction DNS Benchmark + Windows Adapter Switcher, Game Route Profiler, Visual Traceroute, Live Duel Oscilloscope, and 30s Soak Test.
- **Universal Importer & Exporter Studio**: Native Drag & Drop, Messy Persian Telegram Extractor, Cloudflare WARP Registration, Sing-box (Multi-Hop WG→WARP & WARP-in-WARP), Clash/Mihomo, Xray/v2rayN, MikroTik REST/SSH + Rollback + Netwatch, OpenWrt UCI, LAN Wi-Fi Quick Share, and PNG Share Cards.
- **Cyber-SOC Glassmorphism UI**: Full Persian RTL & English LTR, 5 Neon Themes, 60fps Adaptive Radar, World Latency Map, 24h Heatmap, and `6.76 MB` standalone portable Windows EXE.
