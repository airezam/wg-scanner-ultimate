# Security Policy / سیاست امنیتی

## Supported Versions

| Version | Supported |
| :--- | :---: |
| `1.0.x` (Rust + Tauri v2) | ✅ Yes |

## Security Architecture Highlights
- **Zero-Clutter & Zero Telemetry**: No analytics, no crash reporters, no remote tracking, and zero files created beside the `.exe`.
- **Encrypted Secret Storage**: Sensitive credentials (`router_pass`, `warp_privkey`) are encrypted at rest via **Windows DPAPI** (`CryptProtectData` / `CryptUnprotectData`), and `.wgvault` backups use **ChaCha20-Poly1305** + **PBKDF2-HMAC-SHA256** (200,000 iterations).
- **Cryptographic Handshake Verification**: WireGuard `Noise_IKpsk2` Message-1 & Message-2 verification is cross-checked byte-for-byte against independent OpenSSL + RFC 7693 BLAKE2s reference vectors.
- **UI Hardening**: All untrusted config names, Telegram extracts, and network outputs are HTML-escaped before rendering; URL launcher strictly permits `http://`, `https://`, and `tg://`.
- **Ephemeral Temp Cleanup**: Active tunnel configs and LAN Wi-Fi share packs are deleted automatically on disconnect / exit.

## Code Signing Policy & Privacy Policy
- **Code Signing**: Official release binaries are built exclusively via public, reproducible [GitHub Actions](.github/workflows/release.yml) workflows on `windows-latest` runners. Only verified repository maintainers (`@airezam`) may publish release tags or approve signed release artifacts.
- **Privacy Policy**: WG Scanner Ultimate collects **zero telemetry**, **zero analytics**, and **zero personal data**. The application never transmits user configurations, private keys, or scan history to any developer server. Network traffic is strictly limited to user-initiated WireGuard/AmneziaWG probes and user-triggered diagnostics.

## Reporting a Vulnerability / گزارش آسیب‌پذیری
If you discover a security issue, please report it privately rather than opening a public issue:
- **Telegram:** [@airezvm](https://t.me/airezvm)
- **GitHub:** [@airezam](https://github.com/airezam)

<div dir="rtl">

در صورت مشاهده هرگونه مشکل امنیتی، لطفاً به‌جای ثبت Issue عمومی، آن را به‌صورت مستقیم از طریق تلگرام [@airezvm](https://t.me/airezvm) اطلاع دهید تا در سریع‌ترین زمان بررسی و اصلاح شود.

</div>
