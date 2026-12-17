# Changelog

## [1.3.0] — Quantum Apex Flagship Upgrade (20 Major Features)
### Added — Core UX & Automation
- **In-App Auto-Updater (SHA-256 Verified)**: Checks GitHub `/releases/latest`, verifies SHA-256 against `SHA256SUMS.txt`, downloads to `%TEMP%`, and self-replaces/restarts cleanly with zero clutter.
- **One-Click Smart Connect (`⚡ Smart`)**: Scans all servers, selects the top `VERIFIED` server within Quality Guard limits, enables Watchdog, and connects automatically.
- **Dead Config Cleaner**: Export Alive-Only `.zip` archives or move dead `.conf` files in a local folder to `_Dead_Configs/` with one click.
- **Windows Shell Integration & Single-Instance IPC**: Right-click `"Send To → WG Scanner"`, double-click `.conf` file association, and single-instance forwarding so new files open & scan inside the running window.
- **Ready-to-Post Telegram Summary**: Copies formatted bilingual EN/FA Top-5 server rankings ready to paste into Telegram channels/groups.
- **First-Run 3-Step Onboarding Guide (FA / EN)**: Interactive Quick-Start modal accessible anytime via `?` in the titlebar.
- **Clean IP Injector**: Inject your fastest discovered Clean IP:Port into all loaded WireGuard/WARP configs and export as a ready-to-use `.zip`.
- **Subscription URL Manager**: Save, toggle, and auto-sync multiple WireGuard/WARP subscription links on startup.
- **Smart File Renamer**: Automatically names exported configs by country, ping, port, and grade (e.g., `DE_38ms_wg443_Splus.conf`).
- **Arctic Light Theme + Low-Power Lite Mode**: Bright daylight theme plus battery-saving Lite Mode (pauses radar & backdrop animations).

### Added — Advanced Mobile, Analytics & Power-User Suite
- **QR Code Screenshot Importer + AmneziaVPN `vpn://` Decoder**: Drop `.png/.jpg/.webp/.bmp` QR screenshots or paste `vpn://` links to decode and scan instantly.
- **Mobile Client Exporters + QR**: Native exporters & instant QR codes for **AmneziaVPN (`vpn://`)**, **Hiddify Next JSON**, and **NekoBox / v2rayNG**.
- **Per-Server Historical Ping Chart + `💎 Consistent` Badge**: Track server latency/loss across past scans with an interactive line chart and automatic `💎` reliability badge.
- **Side-by-Side ISP Comparison Matrix**: Automatically compares servers across every ISP you scan on, highlighting the fastest ISP & best port for each server.
- **Real In-Tunnel Speed Benchmark (`🚀 Bench Top 3`)**: Connects top 3 servers sequentially via WireGuard (Admin) and ranks them by live in-tunnel Download/Upload Mbps & Cloudflare Colo.
- **Always-On-Top Mini Floating Widget (`📌`)**: Sleek `330×118` floating HUD showing live `↓ / ↑` speed, active server, and 1-click Disconnect/Restore.
- **Global Hotkey (`Ctrl+Alt+W`)**: Connect or disconnect from anywhere in Windows without switching windows.
- **Background Tray Monitor + Native Windows Toast Alerts**: Periodic background health checks on your connected/favorite server with native Windows notifications.
- **Scheduled Auto-Scan**: Run automatic scans every N minutes or at a daily `HH:MM` schedule with notification summary.
- **Headless CLI Mode**: Automate scans & exports from terminal/scripts (`--scan <path> --ports ... --country ... --export out.zip|.csv|.json --json`).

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
