use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::sync::OnceLock;
use std::time::{Duration, Instant};
use tokio::net::{TcpStream, UdpSocket};

use crate::constants::{
    AwgParams, ANTI_SANCTION_DNS, ENCRYPTED_DNS_PROVIDERS, game_route_targets,
};
use crate::crypto::AwgConfig;
use crate::importer::WgServer;
use crate::scanner::{
    compute_burst_loss, compute_percentile, probe_single_handshake, ScanRow,
};
use crate::storage::HistoryEntry;
use crate::tunnel::run_hidden_cmd;

fn build_http_client(timeout_s: u64) -> reqwest::Client {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(timeout_s))
        .user_agent("WGScannerUltimate/1.0")
        .build()
        .unwrap_or_else(|_| reqwest::Client::new())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IspInfo {
    pub isp: String,
    pub ip: String,
}

pub async fn auto_detect_isp() -> IspInfo {
    let client = build_http_client(4);
    if let Ok(resp) = client.get("http://ip-api.com/json/?fields=isp,org,query").send().await {
        if let Ok(v) = resp.json::<serde_json::Value>().await {
            let ip = v["query"].as_str().unwrap_or("?").to_string();
            let raw = v["isp"].as_str().or(v["org"].as_str()).unwrap_or("Unknown");
            let low = raw.to_ascii_lowercase();
            let mapped = if low.contains("irancell") || low.contains("mtn") {
                "Irancell".into()
            } else if low.contains("mci") || low.contains("hamrah") || low.contains("mobile communication") {
                "MCI (Hamrah-e-Avval)".into()
            } else if low.contains("rightel") {
                "Rightel".into()
            } else if low.contains("shatel") {
                "Shatel".into()
            } else if low.contains("tci") || low.contains("telecommunication company of iran") {
                "TCI (Mokhaberat)".into()
            } else if low.contains("mobin") {
                "Mobinnet".into()
            } else if low.contains("zitel") {
                "Zitel".into()
            } else if low.contains("asiatech") {
                "Asiatech".into()
            } else if low.contains("parsonline") || low.contains("pars online") {
                "ParsOnline".into()
            } else {
                raw.chars().take(28).collect()
            };
            return IspInfo { isp: mapped, ip };
        }
    }
    IspInfo {
        isp: "Wi-Fi".into(),
        ip: "Unknown".into(),
    }
}

pub async fn benchmark_single_dns(dns_ip: &str, timeout_ms: u64) -> Option<f64> {
    let ip: IpAddr = dns_ip.parse().ok()?;
    let sock = UdpSocket::bind("0.0.0.0:0").await.ok()?;
    // Minimal DNS query for cloudflare.com A record
    let query: [u8; 32] = [
        0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        10, b'c', b'l', b'o', b'u', b'd', b'f', b'l', b'a', b'r', b'e',
        3, b'c', b'o', b'm', 0x00, 0x00, 0x01, 0x00, 0x01,
    ];
    let t0 = Instant::now();
    sock.send_to(&query, SocketAddr::new(ip, 53)).await.ok()?;
    let mut buf = [0u8; 512];
    match tokio::time::timeout(Duration::from_millis(timeout_ms), sock.recv_from(&mut buf)).await {
        Ok(Ok((n, _))) if n >= 12 => Some((t0.elapsed().as_secs_f64() * 10000.0).round() / 10.0),
        _ => None,
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AntiSanctionDnsRow {
    pub name: String,
    pub primary: String,
    pub secondary: String,
    pub avg_ms: Option<f64>,
    pub ok: bool,
}

pub async fn benchmark_anti_sanction_dns() -> Vec<AntiSanctionDnsRow> {
    let mut handles = Vec::new();
    for &(name, d1, d2) in ANTI_SANCTION_DNS {
        handles.push(tokio::spawn(async move {
            let mut vals = Vec::new();
            for _ in 0..3 {
                if let Some(ms) = benchmark_single_dns(d1, 1100).await {
                    vals.push(ms);
                }
            }
            let avg = if vals.is_empty() {
                None
            } else {
                Some(((vals.iter().sum::<f64>() / vals.len() as f64) * 10.0).round() / 10.0)
            };
            AntiSanctionDnsRow {
                name: name.into(),
                primary: d1.into(),
                secondary: d2.into(),
                ok: avg.is_some(),
                avg_ms: avg,
            }
        }));
    }
    let mut rows = Vec::new();
    for h in handles {
        if let Ok(row) = h.await {
            rows.push(row);
        }
    }
    rows.sort_by(|a, b| {
        (!a.ok)
            .cmp(&(!b.ok))
            .then_with(|| {
                a.avg_ms
                    .unwrap_or(9999.0)
                    .partial_cmp(&b.avg_ms.unwrap_or(9999.0))
                    .unwrap_or(std::cmp::Ordering::Equal)
            })
    });
    rows
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptedDnsRow {
    pub name: String,
    pub ip: String,
    pub doh_ms: Option<f64>,
    pub dot_ms: Option<f64>,
}

pub async fn benchmark_encrypted_dns() -> Vec<EncryptedDnsRow> {
    let client = build_http_client(3);
    let mut handles = Vec::new();
    for &(name, doh_url, dot_host, dot_port) in ENCRYPTED_DNS_PROVIDERS {
        let cl = client.clone();
        handles.push(tokio::spawn(async move {
            let t0 = Instant::now();
            let doh_ms = match cl
                .get(format!("{doh_url}?name=cloudflare.com&type=A"))
                .header("Accept", "application/dns-json")
                .send()
                .await
            {
                Ok(r) if matches!(r.status().as_u16(), 200 | 400 | 415) => {
                    Some((t0.elapsed().as_secs_f64() * 10000.0).round() / 10.0)
                }
                _ => None,
            };
            let t1 = Instant::now();
            let dot_ms = match tokio::time::timeout(
                Duration::from_millis(2200),
                TcpStream::connect((dot_host, dot_port)),
            )
            .await
            {
                Ok(Ok(_)) => Some((t1.elapsed().as_secs_f64() * 10000.0).round() / 10.0),
                _ => None,
            };
            EncryptedDnsRow {
                name: name.into(),
                ip: dot_host.into(),
                doh_ms,
                dot_ms,
            }
        }));
    }
    let mut out = Vec::new();
    for h in handles {
        if let Ok(r) = h.await {
            out.push(r);
        }
    }
    out
}

pub fn get_active_windows_adapter() -> Option<String> {
    let (rc, out, _) = run_hidden_cmd("netsh", &["interface", "show", "interface"]);
    if rc != 0 {
        return None;
    }
    static COL_RE: OnceLock<Regex> = OnceLock::new();
    let re = COL_RE.get_or_init(|| Regex::new(r"\s{2,}").unwrap());
    let mut fallback = None;
    for line in out.lines() {
        if line.contains("Connected") && line.contains("Dedicated") {
            let parts: Vec<&str> = re.split(line.trim()).collect();
            if parts.len() >= 4 {
                let name = parts.last().unwrap().trim().to_string();
                let low = name.to_ascii_lowercase();
                if low.contains("wi-fi") || low.contains("wifi") || low.contains("ethernet") || low.contains("lan") {
                    return Some(name);
                }
                if !low.contains("wireguard")
                    && !low.contains("wintun")
                    && !low.contains("loopback")
                    && fallback.is_none()
                {
                    fallback = Some(name);
                }
            }
        }
    }
    fallback
}

pub fn set_windows_adapter_dns(primary: &str, secondary: &str) -> Result<String, String> {
    let p_ip: IpAddr = primary
        .trim()
        .parse()
        .map_err(|_| format!("Invalid primary DNS IP: '{primary}'"))?;
    let p_str = p_ip.to_string();
    let s_str = if secondary.trim().is_empty() {
        None
    } else {
        let s_ip: IpAddr = secondary
            .trim()
            .parse()
            .map_err(|_| format!("Invalid secondary DNS IP: '{secondary}'"))?;
        Some(s_ip.to_string())
    };
    let Some(adapter) = get_active_windows_adapter() else {
        return Err("Could not detect active Wi-Fi/Ethernet adapter.".into());
    };
    let name_arg = format!("name={adapter}");
    let (rc, out, err) = run_hidden_cmd("netsh", &["interface", "ip", "set", "dns", &name_arg, "static", &p_str, "primary"]);
    if rc != 0 {
        return Err(format!("Failed (Run as Admin!): {}", if err.is_empty() { out } else { err }));
    }
    if let Some(ref sec) = s_str {
        let _ = run_hidden_cmd("netsh", &["interface", "ip", "add", "dns", &name_arg, sec, "index=2"]);
    }
    let _ = run_hidden_cmd("ipconfig", &["/flushdns"]);
    Ok(format!("Applied DNS ({p_str}, {}) to '{adapter}'!", s_str.as_deref().unwrap_or("-")))
}

pub fn restore_windows_adapter_dhcp() -> Result<String, String> {
    let Some(adapter) = get_active_windows_adapter() else {
        return Err("Could not detect active adapter.".into());
    };
    let name_arg = format!("name={adapter}");
    let (rc, out, err) = run_hidden_cmd("netsh", &["interface", "ip", "set", "dns", &name_arg, "dhcp"]);
    if rc != 0 {
        return Err(format!("Failed (Run as Admin!): {}", if err.is_empty() { out } else { err }));
    }
    let _ = run_hidden_cmd("ipconfig", &["/flushdns"]);
    Ok(format!("Restored DHCP DNS on '{adapter}'."))
}

pub fn flush_windows_dns_cache() -> Result<String, String> {
    let (rc, out, err) = run_hidden_cmd("ipconfig", &["/flushdns"]);
    if rc == 0 {
        Ok(out.trim().to_string())
    } else {
        Err(if err.is_empty() { out } else { err })
    }
}

pub fn detect_optimal_mtu() -> (u16, String) {
    let mut lo = 1280u16;
    let mut hi = 1472u16;
    let mut best_payload = 1280u16;
    for _ in 0..7 {
        if lo > hi {
            break;
        }
        let mid = (lo + hi) / 2;
        let ms = mid.to_string();
        let (rc, out, _) = run_hidden_cmd("ping", &["-n", "1", "-f", "-l", &ms, "-w", "900", "1.1.1.1"]);
        let ok = rc == 0 && !out.to_ascii_lowercase().contains("fragmented");
        if ok {
            best_payload = mid;
            lo = mid + 1;
        } else {
            hi = mid.saturating_sub(1);
        }
    }
    // Path MTU = payload + 28 (IPv4+ICMP), WireGuard MTU = Path MTU - 80 (clamped 1280..1420)
    let path_mtu = best_payload + 28;
    let wg_mtu = path_mtu.saturating_sub(80).clamp(1280, 1420);
    (wg_mtu, format!("Detected Path MTU = {path_mtu}B -> Optimal WireGuard MTU = {wg_mtu}"))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicingRow {
    pub size_b: u16,
    pub avg_ms: Option<f64>,
    pub loss_pct: f64,
    pub status: String,
}

pub fn run_packet_policing_probe(target_ip: &str) -> Vec<PolicingRow> {
    static PING_RE: OnceLock<Regex> = OnceLock::new();
    let re = PING_RE.get_or_init(|| Regex::new(r"(?i)[=<]\s*(\d+)\s*(?:ms|мс)").unwrap());
    let mut out = Vec::new();
    for sz in [64u16, 512, 1280] {
        let payload = sz.saturating_sub(28).max(32).to_string();
        let (_, stdout, _) = run_hidden_cmd("ping", &["-n", "4", "-f", "-l", &payload, "-w", "1000", target_ip]);
        let rtts: Vec<f64> = re
            .captures_iter(&stdout)
            .filter_map(|c| c[1].parse::<f64>().ok())
            .take(4)
            .collect();
        let frag = stdout.to_ascii_lowercase().contains("fragmented");
        let loss = ((4usize.saturating_sub(rtts.len())) as f64 / 4.0) * 100.0;
        let avg = if rtts.is_empty() {
            None
        } else {
            Some(((rtts.iter().sum::<f64>() / rtts.len() as f64) * 10.0).round() / 10.0)
        };
        let status = if frag {
            "FRAGMENTED"
        } else if loss == 0.0 {
            "OK"
        } else if loss < 100.0 {
            "POLICED"
        } else {
            "DROPPED"
        };
        out.push(PolicingRow {
            size_b: sz,
            avg_ms: avg,
            loss_pct: loss,
            status: status.into(),
        });
    }
    out
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ColoInfo {
    pub ok: bool,
    pub ip: String,
    pub loc: String,
    pub colo: String,
    pub warp: String,
    pub tls: String,
}

pub async fn check_cloudflare_colo() -> ColoInfo {
    let client = build_http_client(4);
    if let Ok(resp) = client.get("https://www.cloudflare.com/cdn-cgi/trace").send().await {
        if let Ok(body) = resp.text().await {
            let mut kv = HashMap::new();
            for l in body.lines() {
                if let Some((k, v)) = l.split_once('=') {
                    kv.insert(k.trim().to_string(), v.trim().to_string());
                }
            }
            return ColoInfo {
                ok: true,
                ip: kv.remove("ip").unwrap_or_else(|| "?".into()),
                loc: kv.remove("loc").unwrap_or_else(|| "?".into()),
                colo: kv.remove("colo").unwrap_or_else(|| "?".into()),
                warp: kv.remove("warp").unwrap_or_else(|| "off".into()),
                tls: kv.remove("tls").unwrap_or_else(|| "?".into()),
            };
        }
    }
    ColoInfo { ok: false, ip: "?".into(), loc: "?".into(), colo: "?".into(), warp: "off".into(), tls: "?".into() }
}

pub async fn check_tls_mtu_sanity() -> (bool, String) {
    let client = build_http_client(4);
    let mut ok_n = 0;
    for u in ["https://www.cloudflare.com/cdn-cgi/trace", "https://api.github.com/zen"] {
        if let Ok(r) = client.get(u).send().await {
            if r.text().await.map(|t| !t.is_empty()).unwrap_or(false) {
                ok_n += 1;
            }
        }
    }
    match ok_n {
        2 => (true, "TLS Large-Record Sanity OK (no HTTPS MTU fragmentation stall).".into()),
        1 => (true, "Partial TLS reachability — consider lowering MTU to 1280.".into()),
        _ => (false, "TLS requests timed out — likely MTU blackhole or blocked tunnel! Try MTU=1280.".into()),
    }
}

pub async fn check_dual_stack() -> (bool, String) {
    if let Ok(sock) = UdpSocket::bind("[::]:0").await {
        if sock.connect("[2606:4700:4700::1111]:53").await.is_ok() {
            if let Ok(local) = sock.local_addr() {
                let s = local.ip().to_string();
                if !s.starts_with("::1") {
                    let short: String = s.chars().take(22).collect();
                    return (true, format!("Dual-Stack IPv4 + IPv6 Ready ({short})"));
                }
            }
        }
    }
    (false, "IPv4 Only (no active IPv6 route)".into())
}

pub async fn check_ipv6_leak() -> (String, String) {
    let client = build_http_client(3);
    if let Ok(resp) = client.get("https://api6.ipify.org?format=json").send().await {
        if let Ok(v) = resp.json::<serde_json::Value>().await {
            if let Some(ip6) = v["ip"].as_str() {
                if ip6.contains(':') {
                    return ("EXPOSED".into(), format!("Public IPv6 reachable: {ip6}"));
                }
            }
        }
    }
    ("SAFE".into(), "No public IPv6 leak detected.".into())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DpiFinding {
    pub name: String,
    pub status: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DpiReport {
    pub verdict: String,
    pub findings: Vec<DpiFinding>,
    pub recommendations: Vec<String>,
    pub auto_fix: serde_json::Value,
}

pub async fn run_dpi_analyzer(
    default_priv: Option<&str>,
    servers: &[WgServer],
    ports: &[u16],
) -> DpiReport {
    let mut findings = Vec::new();
    let mut recs = Vec::new();
    let mut auto_fix = serde_json::Map::new();

    let dns_ok = benchmark_single_dns("1.1.1.1", 1200).await;
    findings.push(DpiFinding {
        name: "Raw UDP 53 (DNS)".into(),
        status: if dns_ok.is_some() { "OK".into() } else { "WARN".into() },
        detail: dns_ok
            .map(|m| format!("1.1.1.1 replied in {m:.1}ms"))
            .unwrap_or_else(|| "UDP 53 blocked or filtered by ISP".into()),
    });

    let (mtu, mtu_msg) = tokio::task::spawn_blocking(detect_optimal_mtu)
        .await
        .unwrap_or((1280, "Fallback MTU=1280".into()));
    findings.push(DpiFinding {
        name: "Path MTU Probe".into(),
        status: if mtu >= 1340 { "OK".into() } else { "WARN".into() },
        detail: mtu_msg,
    });
    auto_fix.insert("mtu_value".into(), serde_json::json!(mtu.to_string()));

    let mut std_hits = 0usize;
    let mut awg_hits = 0usize;
    if let (Some(priv_k), Some(sample)) = (default_priv, servers.first()) {
        let p = ports.first().copied().unwrap_or(443);
        let std_awg = AwgConfig::default();
        for s in servers.iter().take(4) {
            if probe_single_handshake(priv_k, s, p, 1.1, &std_awg).await.0.is_some() {
                std_hits += 1;
            }
        }
        let junk_awg = AwgConfig::from_params(
            true,
            &AwgParams {
                jc: "4".into(),
                jmin: "40".into(),
                jmax: "80".into(),
                i1: "<b 0xc30000000108><r 8><b 0x08><r 8><b 0x00><r 48>".into(),
                ..AwgParams::default()
            },
        );
        for s in servers.iter().take(4) {
            if probe_single_handshake(priv_k, s, p, 1.1, &junk_awg).await.0.is_some() {
                awg_hits += 1;
            }
        }
        findings.push(DpiFinding {
            name: format!("WG Header vs AWG (wg:{p})"),
            status: if std_hits > 0 { "OK".into() } else if awg_hits > 0 { "DPI".into() } else { "FAIL".into() },
            detail: format!("Standard WG: {std_hits}/4 | AWG QUIC+Junk: {awg_hits}/4 (sample: {})", sample.name),
        });
    }

    let verdict = if std_hits == 0 && awg_hits > 0 {
        recs.push("ISP is fingerprinting standard WireGuard Type-1 headers! Enable AmneziaWG 1.5 QUIC Mimicry + Junk.".into());
        auto_fix.insert("awg_enabled".into(), serde_json::json!(true));
        auto_fix.insert("preset".into(), serde_json::json!("Strict Censorship"));
        auto_fix.insert("stealth_pacing".into(), serde_json::json!(true));
        "WIREGUARD HEADER DPI DETECTED (AWG BYPASSES IT!)"
    } else if std_hits == 0 && dns_ok.is_none() {
        recs.push("Strict UDP/port filtering active. Enable Stealth Pacing, MTU=1280, and run 18-Port Discovery.".into());
        auto_fix.insert("preset".into(), serde_json::json!("Strict Censorship"));
        auto_fix.insert("mtu_value".into(), serde_json::json!("1280"));
        auto_fix.insert("rate_pps".into(), serde_json::json!(90));
        "STRICT UDP / PORT FILTERING"
    } else {
        recs.push(format!("Clean UDP path detected. Recommended MTU={mtu} with Gaming/Daily preset."));
        "OPEN / LIGHT FILTERING"
    };

    DpiReport {
        verdict: verdict.into(),
        findings,
        recommendations: recs,
        auto_fix: serde_json::Value::Object(auto_fix),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SpeedCurveResult {
    pub ok: bool,
    pub samples: Vec<f64>,
    pub avg_mbps: f64,
    pub peak_mbps: f64,
    pub tail_mbps: f64,
    pub verdict: String,
    pub details: String,
}

pub async fn run_speed_curve_test<F>(duration_s: usize, on_tick: F) -> SpeedCurveResult
where
    F: Fn(usize, f64) + Send + Sync,
{
    let client = build_http_client(14);
    let mut samples = Vec::new();
    for url in [
        "https://speed.cloudflare.com/__down?bytes=50000000",
        "https://proof.ovh.net/files/10Mb.dat",
    ] {
        if let Ok(mut resp) = client.get(url).send().await {
            let mut sec_bytes = 0usize;
            let mut sec_start = Instant::now();
            while samples.len() < duration_s {
                match tokio::time::timeout(Duration::from_secs(3), resp.chunk()).await {
                    Ok(Ok(Some(chunk))) => {
                        sec_bytes += chunk.len();
                        let dt = sec_start.elapsed().as_secs_f64();
                        if dt >= 1.0 {
                            let mbps = ((sec_bytes as f64 * 8.0) / (dt * 1_000_000.0) * 100.0).round() / 100.0;
                            samples.push(mbps);
                            on_tick(samples.len(), mbps);
                            sec_bytes = 0;
                            sec_start = Instant::now();
                        }
                    }
                    _ => break,
                }
            }
            if !samples.is_empty() {
                break;
            }
        }
    }

    if samples.is_empty() {
        return SpeedCurveResult {
            ok: false,
            samples: Vec::new(),
            avg_mbps: 0.0,
            peak_mbps: 0.0,
            tail_mbps: 0.0,
            verdict: "DEAD / BLOCKED".into(),
            details: "Could not sustain download stream — endpoint blocked or zero throughput.".into(),
        };
    }

    let avg = ((samples.iter().sum::<f64>() / samples.len() as f64) * 100.0).round() / 100.0;
    let peak = samples.iter().copied().fold(0.0f64, f64::max);
    let head_n = samples.len().min(3);
    let head_avg = samples[..head_n].iter().sum::<f64>() / head_n as f64;
    let tail_slice = if samples.len() > 3 { &samples[3..] } else { &samples[..] };
    let tail_avg = ((tail_slice.iter().sum::<f64>() / tail_slice.len() as f64) * 100.0).round() / 100.0;

    let (verdict, details) = if samples.len() < 4 && avg < 0.5 {
        ("DPI 10KB-DROP TRAP", format!("Stream stalled early ({}s, avg {avg} Mbps).", samples.len()))
    } else if samples.len() >= 5 && head_avg > 2.0 && (tail_avg < 0.45 || tail_avg < head_avg * 0.25) {
        ("DPI THROTTLED (3s DROP)", format!("First 3s averaged {head_avg:.1} Mbps then dropped to {tail_avg:.1} Mbps!"))
    } else if avg < 1.0 {
        ("SLOW / CONGESTED", format!("Sustained {avg:.2} Mbps (peak {peak:.1} Mbps)."))
    } else {
        ("STABLE HIGH-SPEED", format!("Clean sustained stream: Avg {avg:.1} Mbps | Peak {peak:.1} Mbps | Tail {tail_avg:.1} Mbps."))
    };

    SpeedCurveResult {
        ok: true,
        samples,
        avg_mbps: avg,
        peak_mbps: peak,
        tail_mbps: tail_avg,
        verdict: verdict.into(),
        details,
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FullSpeedProbe {
    pub dl_mbps: f64,
    pub ul_mbps: f64,
    pub colo: String,
    pub loc: String,
    pub ip: String,
}

pub async fn quick_full_speed_probe() -> FullSpeedProbe {
    let client = build_http_client(6);
    let mut dl_mbps = 0.0;
    if let Ok(mut resp) = client.get("https://speed.cloudflare.com/__down?bytes=4000000").send().await {
        let t0 = Instant::now();
        let mut total = 0usize;
        while t0.elapsed() < Duration::from_millis(2500) {
            match tokio::time::timeout(Duration::from_secs(2), resp.chunk()).await {
                Ok(Ok(Some(c))) => total += c.len(),
                _ => break,
            }
        }
        let dt = t0.elapsed().as_secs_f64().max(0.05);
        if total > 20_000 {
            dl_mbps = ((total as f64 * 8.0) / (dt * 1_000_000.0) * 100.0).round() / 100.0;
        }
    }

    let mut ul_mbps = 0.0;
    let payload = vec![0x5Au8; 384_000];
    let t1 = Instant::now();
    if client.post("https://speed.cloudflare.com/__up").body(payload.clone()).send().await.is_ok() {
        let dt = t1.elapsed().as_secs_f64().max(0.05);
        ul_mbps = ((payload.len() as f64 * 8.0) / (dt * 1_000_000.0) * 100.0).round() / 100.0;
    }

    let colo = check_cloudflare_colo().await;
    FullSpeedProbe {
        dl_mbps,
        ul_mbps,
        colo: colo.colo,
        loc: colo.loc,
        ip: colo.ip,
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReadinessItem {
    pub category: String,
    pub label: String,
    pub ok: bool,
    pub ms: Option<f64>,
    pub note: String,
}

pub async fn run_readiness_matrix() -> Vec<ReadinessItem> {
    let client = build_http_client(4);
    let targets = [
        ("AI", "ChatGPT / OpenAI", "https://chatgpt.com/"),
        ("AI", "Claude / Anthropic", "https://claude.ai/"),
        ("AI", "Gemini / Google", "https://gemini.google.com/"),
        ("Gaming", "Riot EU (Frankfurt)", "tcp://162.249.72.1:443"),
        ("Gaming", "Valve Steam", "https://store.steampowered.com/"),
        ("Gaming", "AWS Gaming EU", "tcp://dynamodb.eu-central-1.amazonaws.com:443"),
        ("Social", "Telegram API", "https://api.telegram.org/"),
        ("Social", "YouTube", "https://www.youtube.com/generate_204"),
        ("Social", "Discord", "https://discord.com/api/v10/gateway"),
        ("Dev", "GitHub", "https://api.github.com/"),
        ("Dev", "PyPI", "https://pypi.org/simple/"),
        ("Dev", "Docker Hub", "https://hub.docker.com/"),
    ];
    let mut handles = Vec::new();
    for (cat, lbl, url) in targets {
        let cl = client.clone();
        handles.push(tokio::spawn(async move {
            let t0 = Instant::now();
            if let Some(hp) = url.strip_prefix("tcp://") {
                let ok = tokio::time::timeout(Duration::from_millis(2400), TcpStream::connect(hp))
                    .await
                    .map(|r| r.is_ok())
                    .unwrap_or(false);
                return ReadinessItem {
                    category: cat.into(),
                    label: lbl.into(),
                    ok,
                    ms: if ok { Some((t0.elapsed().as_secs_f64() * 10000.0).round() / 10.0) } else { None },
                    note: if ok { "TCP OK".into() } else { "BLOCKED".into() },
                };
            }
            match cl.get(url).send().await {
                Ok(r) => {
                    let code = r.status().as_u16();
                    let ok = code < 400 || matches!(code, 401 | 404 | 405);
                    ReadinessItem {
                        category: cat.into(),
                        label: lbl.into(),
                        ok,
                        ms: Some((t0.elapsed().as_secs_f64() * 10000.0).round() / 10.0),
                        note: if code == 403 { "CAPTCHA/403".into() } else { format!("HTTP {code}") },
                    }
                }
                Err(_) => ReadinessItem {
                    category: cat.into(),
                    label: lbl.into(),
                    ok: false,
                    ms: None,
                    note: "TIMEOUT".into(),
                },
            }
        }));
    }
    let mut out = Vec::new();
    for h in handles {
        if let Ok(item) = h.await {
            out.push(item);
        }
    }
    out
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BufferbloatResult {
    pub ok: bool,
    pub idle_ms: f64,
    pub loaded_ms: f64,
    pub delta_ms: f64,
    pub grade: String,
}

pub async fn run_bufferbloat_test() -> BufferbloatResult {
    async fn tcp_ping() -> Option<f64> {
        let t0 = Instant::now();
        match tokio::time::timeout(Duration::from_millis(1800), TcpStream::connect("1.1.1.1:443")).await {
            Ok(Ok(_)) => Some(t0.elapsed().as_secs_f64() * 1000.0),
            _ => None,
        }
    }
    let mut idle = Vec::new();
    for _ in 0..5 {
        if let Some(m) = tcp_ping().await {
            idle.push(m);
        }
        tokio::time::sleep(Duration::from_millis(120)).await;
    }
    if idle.is_empty() {
        return BufferbloatResult { ok: false, idle_ms: 0.0, loaded_ms: 0.0, delta_ms: 0.0, grade: "FAIL".into() };
    }
    let idle_avg = idle.iter().sum::<f64>() / idle.len() as f64;
    let client = build_http_client(8);
    let dl = tokio::spawn(async move {
        if let Ok(mut r) = client.get("https://speed.cloudflare.com/__down?bytes=15000000").send().await {
            while let Ok(Some(_)) = r.chunk().await {}
        }
    });
    tokio::time::sleep(Duration::from_millis(450)).await;
    let mut loaded = Vec::new();
    for _ in 0..7 {
        if let Some(m) = tcp_ping().await {
            loaded.push(m);
        }
        tokio::time::sleep(Duration::from_millis(220)).await;
    }
    dl.abort();
    if loaded.is_empty() {
        return BufferbloatResult { ok: false, idle_ms: idle_avg, loaded_ms: 0.0, delta_ms: 0.0, grade: "FAIL".into() };
    }
    let loaded_avg = loaded.iter().sum::<f64>() / loaded.len() as f64;
    let delta = (loaded_avg - idle_avg).max(0.0);
    let grade = if delta < 10.0 {
        "A+"
    } else if delta < 30.0 {
        "A"
    } else if delta < 60.0 {
        "B"
    } else if delta < 120.0 {
        "C"
    } else {
        "D / F"
    };
    BufferbloatResult {
        ok: true,
        idle_ms: (idle_avg * 10.0).round() / 10.0,
        loaded_ms: (loaded_avg * 10.0).round() / 10.0,
        delta_ms: (delta * 10.0).round() / 10.0,
        grade: grade.into(),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GameRouteRow {
    pub label: String,
    pub endpoint: String,
    pub grade: String,
    pub avg_ms: f64,
    pub p50_ms: f64,
    pub p95_ms: f64,
    pub p99_ms: f64,
    pub jitter_ms: f64,
    pub loss_pct: f64,
    pub burst_loss: usize,
    pub reachable: bool,
}

pub async fn run_game_route_profiler(preset: &str) -> Vec<GameRouteRow> {
    let targets = game_route_targets(preset);
    let mut handles = Vec::new();
    for (label, host, port) in targets {
        handles.push(tokio::spawn(async move {
            let probes = 8usize;
            let mut rtts = Vec::new();
            let mut flags = Vec::new();
            for _ in 0..probes {
                let t0 = Instant::now();
                let ok = tokio::time::timeout(Duration::from_millis(1800), TcpStream::connect((host, port)))
                    .await
                    .map(|r| r.is_ok())
                    .unwrap_or(false);
                if ok {
                    rtts.push(t0.elapsed().as_secs_f64() * 1000.0);
                    flags.push(true);
                } else {
                    flags.push(false);
                }
                tokio::time::sleep(Duration::from_millis(110)).await;
            }
            let loss = ((probes - rtts.len()) as f64 / probes as f64) * 100.0;
            let burst = compute_burst_loss(&flags);
            if rtts.is_empty() {
                GameRouteRow {
                    label: label.into(),
                    endpoint: format!("{host}:{port}"),
                    grade: "DEAD".into(),
                    avg_ms: 0.0, p50_ms: 0.0, p95_ms: 0.0, p99_ms: 0.0, jitter_ms: 0.0,
                    loss_pct: 100.0, burst_loss: burst, reachable: false,
                }
            } else {
                let mut sr = rtts.clone();
                sr.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
                let avg = rtts.iter().sum::<f64>() / rtts.len() as f64;
                let p50 = compute_percentile(&sr, 50.0);
                let p95 = compute_percentile(&sr, 95.0);
                let p99 = compute_percentile(&sr, 99.0);
                let jit = if rtts.len() >= 2 {
                    rtts.windows(2).map(|w| (w[1] - w[0]).abs()).sum::<f64>() / (rtts.len() - 1) as f64
                } else {
                    0.0
                };
                let grade = if p95 < 85.0 && jit < 8.0 && loss == 0.0 {
                    "S+"
                } else if p95 < 130.0 && loss < 15.0 {
                    "A"
                } else if p95 < 190.0 {
                    "B"
                } else {
                    "C"
                };
                GameRouteRow {
                    label: label.into(),
                    endpoint: format!("{host}:{port}"),
                    grade: grade.into(),
                    avg_ms: (avg * 10.0).round() / 10.0,
                    p50_ms: (p50 * 10.0).round() / 10.0,
                    p95_ms: (p95 * 10.0).round() / 10.0,
                    p99_ms: (p99 * 10.0).round() / 10.0,
                    jitter_ms: (jit * 10.0).round() / 10.0,
                    loss_pct: (loss * 10.0).round() / 10.0,
                    burst_loss: burst,
                    reachable: true,
                }
            }
        }));
    }
    let mut rows = Vec::new();
    for h in handles {
        if let Ok(r) = h.await {
            rows.push(r);
        }
    }
    rows.sort_by(|a, b| {
        (!a.reachable)
            .cmp(&(!b.reachable))
            .then_with(|| a.p95_ms.partial_cmp(&b.p95_ms).unwrap_or(std::cmp::Ordering::Equal))
    });
    rows
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TraceHop {
    pub hop: u32,
    pub ip: String,
    pub avg_ms: Option<f64>,
}

pub fn trace_route_hops(target_ip: &str) -> Vec<TraceHop> {
    let Ok(parsed_ip) = target_ip.trim().parse::<IpAddr>() else {
        return Vec::new();
    };
    let clean_ip = parsed_ip.to_string();
    let (_, out, _) = run_hidden_cmd("tracert", &["-d", "-h", "16", "-w", "900", &clean_ip]);
    static LINE_RE: OnceLock<Regex> = OnceLock::new();
    static MS_RE: OnceLock<Regex> = OnceLock::new();
    static IP_RE: OnceLock<Regex> = OnceLock::new();
    let line_re = LINE_RE.get_or_init(|| Regex::new(r"^\s*(\d+)\s+(.+)$").unwrap());
    let ms_re = MS_RE.get_or_init(|| Regex::new(r"(?i)(<\s*1|\d+)\s*(?:ms|мс)").unwrap());
    let ip_re = IP_RE.get_or_init(|| Regex::new(r"(\d+\.\d+\.\d+\.\d+|[0-9a-fA-F:]{4,})").unwrap());
    let mut hops = Vec::new();
    for line in out.lines() {
        let Some(cap) = line_re.captures(line) else {
            continue;
        };
        let hop: u32 = cap[1].parse().unwrap_or(0);
        let rest = &cap[2];
        let rtts: Vec<f64> = ms_re
            .captures_iter(rest)
            .filter_map(|c| {
                if c[1].starts_with('<') {
                    Some(0.5)
                } else {
                    c[1].parse::<f64>().ok()
                }
            })
            .collect();
        let ip = ip_re
            .captures(rest)
            .filter(|c| c[1].contains('.') || c[1].contains(':'))
            .map(|c| c[1].to_string())
            .unwrap_or_else(|| "*".into());
        let avg = if rtts.is_empty() {
            None
        } else {
            Some(((rtts.iter().sum::<f64>() / rtts.len() as f64) * 10.0).round() / 10.0)
        };
        hops.push(TraceHop { hop, ip, avg_ms: avg });
    }
    hops
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GeoIpInfo {
    pub country_code: String,
    pub country: String,
    pub city: String,
    pub isp: String,
    pub asn: String,
    pub ip_type: String,
    pub label: String,
}

pub async fn batch_lookup_geoip(ips: &[String]) -> HashMap<String, GeoIpInfo> {
    let mut unique = Vec::new();
    let mut seen = HashSet::new();
    for ip in ips {
        if !ip.contains(':') && seen.insert(ip.clone()) {
            unique.push(ip.clone());
            if unique.len() >= 100 {
                break;
            }
        }
    }
    let mut out = HashMap::new();
    if unique.is_empty() {
        return out;
    }
    let payload: Vec<_> = unique
        .iter()
        .map(|ip| serde_json::json!({"query": ip, "fields": "status,query,countryCode,country,city,isp,org,as,mobile,hosting"}))
        .collect();
    let client = build_http_client(6);
    if let Ok(resp) = client.post("http://ip-api.com/batch").json(&payload).send().await {
        if let Ok(items) = resp.json::<Vec<serde_json::Value>>().await {
            for it in items {
                if it["status"].as_str() == Some("success") {
                    if let Some(q) = it["query"].as_str() {
                        let cc = it["countryCode"].as_str().unwrap_or("??").to_string();
                        let country = it["country"].as_str().unwrap_or(&cc).to_string();
                        let city = it["city"].as_str().unwrap_or("").to_string();
                        let isp = it["isp"].as_str().or(it["org"].as_str()).unwrap_or("").to_string();
                        let asn = it["as"].as_str().unwrap_or("").split(' ').next().unwrap_or("").to_string();
                        let tag = if it["mobile"].as_bool().unwrap_or(false) {
                            "MOBILE"
                        } else if it["hosting"].as_bool().unwrap_or(false) {
                            "DC"
                        } else {
                            "RES"
                        };
                        let isp_short: String = isp.chars().take(14).collect();
                        let label = format!("[{cc}] {city} ({}) {tag}", if asn.is_empty() { isp_short.as_str() } else { asn.as_str() });
                        out.insert(
                            q.to_string(),
                            GeoIpInfo {
                                country_code: cc,
                                country,
                                city,
                                isp,
                                asn,
                                ip_type: tag.into(),
                                label,
                            },
                        );
                    }
                }
            }
        }
    }
    out
}

pub fn resolve_domains_to_cidrs(domains_text: &str) -> (Vec<String>, Vec<String>) {
    let mut cidrs = Vec::new();
    let mut failed = Vec::new();
    let mut seen = HashSet::new();
    for raw in domains_text.split(|c: char| c.is_whitespace() || c == ',' || c == ';') {
        let dom = raw
            .trim()
            .to_ascii_lowercase()
            .trim_start_matches("https://")
            .trim_start_matches("http://")
            .split('/')
            .next()
            .unwrap_or("")
            .to_string();
        if dom.is_empty() {
            continue;
        }
        let mut found = false;
        if let Ok(addrs) = (dom.as_str(), 443u16).to_socket_addrs() {
            for a in addrs {
                if let IpAddr::V4(v4) = a.ip() {
                    let c = format!("{v4}/32");
                    if seen.insert(c.clone()) {
                        cidrs.push(c);
                    }
                    found = true;
                }
            }
        }
        if !found {
            failed.push(dom);
        }
    }
    (cidrs, failed)
}

pub fn compute_isp_advisor(history: &[HistoryEntry]) -> String {
    if history.is_empty() {
        return "No scan history yet. Run scans on your ISPs (Wi-Fi, Irancell, MCI...) to unlock ISP Advisor.".into();
    }
    let cur_hr = chrono::Local::now().format("%H").to_string().parse::<i32>().unwrap_or(12);
    let mut by_isp: HashMap<String, Vec<&HistoryEntry>> = HashMap::new();
    for h in history {
        by_isp.entry(h.isp.clone()).or_default().push(h);
    }
    let mut scored: Vec<(f64, f64, String, String, usize)> = Vec::new();
    for (isp, items) in by_isp {
        let hr_items: Vec<&HistoryEntry> = items
            .iter()
            .copied()
            .filter(|h| {
                let d = (h.hour as i32 - cur_hr).abs();
                d <= 2 || d >= 22
            })
            .collect();
        let active = if hr_items.is_empty() { &items } else { &hr_items };
        let mut p_rates: HashMap<String, Vec<f64>> = HashMap::new();
        let mut best_ping = 9999.0f64;
        for h in active {
            for (p, st) in &h.port_summary {
                let r = (st.replied as f64 / st.total.max(1) as f64) * 100.0;
                p_rates.entry(p.clone()).or_default().push(r);
                if let Some(bm) = st.best_ms {
                    best_ping = best_ping.min(bm);
                }
            }
        }
        let (bp, best_rate) = p_rates
            .into_iter()
            .map(|(p, v)| (p, v.iter().sum::<f64>() / v.len().max(1) as f64))
            .max_by(|a, b| a.1.partial_cmp(&b.1).unwrap_or(std::cmp::Ordering::Equal))
            .unwrap_or(("-".into(), 0.0));
        scored.push((best_rate, best_ping, isp, format!("wg:{bp}"), items.len()));
    }
    scored.sort_by(|a, b| {
        b.0.partial_cmp(&a.0)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.1.partial_cmp(&b.1).unwrap_or(std::cmp::Ordering::Equal))
    });
    let top = &scored[0];
    let ps = if top.1 < 9000.0 { format!("{:.0}ms", top.1) } else { "-".into() };
    let mut lines = vec![format!(
        "★ Best ISP right now (~{:02}:00): {} on {} ({:.0}% reachability, best {})",
        cur_hr, top.2, top.3, top.0, ps
    )];
    for r in scored.iter().skip(1).take(3) {
        let p = if r.1 < 9000.0 { format!("{:.0}ms", r.1) } else { "-".into() };
        lines.push(format!("  • Runner-up: {} -> {} ({:.0}%, best {}, {} scans)", r.2, r.3, r.0, p, r.4));
    }
    lines.join("\n")
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BurstVerifyRow {
    pub id: String,
    pub name: String,
    pub status: String,
    pub avg_ms: f64,
    pub p95_ms: f64,
    pub jitter_ms: f64,
    pub loss_pct: f64,
    pub burst_loss: usize,
}

pub async fn deep_verify_burst(default_priv: &str, row: &ScanRow, awg: &AwgConfig) -> BurstVerifyRow {
    let mut rtts = Vec::new();
    let mut flags = Vec::new();
    for _ in 0..8 {
        let (ms, st) = probe_single_handshake(default_priv, &row.server, row.port, 1.0, awg).await;
        if let Some(m) = ms {
            if st != "SPOOFED" {
                rtts.push(m);
                flags.push(true);
            } else {
                flags.push(false);
            }
        } else {
            flags.push(false);
        }
        tokio::time::sleep(Duration::from_millis(130)).await;
    }
    let loss = ((8 - rtts.len()) as f64 / 8.0) * 100.0;
    let burst = compute_burst_loss(&flags);
    if rtts.is_empty() {
        return BurstVerifyRow {
            id: row.id.clone(),
            name: row.name.clone(),
            status: "DEAD".into(),
            avg_ms: 0.0, p95_ms: 0.0, jitter_ms: 0.0, loss_pct: 100.0, burst_loss: burst,
        };
    }
    let mut sr = rtts.clone();
    sr.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let avg = rtts.iter().sum::<f64>() / rtts.len() as f64;
    let p95 = compute_percentile(&sr, 95.0);
    let jit = if rtts.len() >= 2 {
        rtts.windows(2).map(|w| (w[1] - w[0]).abs()).sum::<f64>() / (rtts.len() - 1) as f64
    } else {
        0.0
    };
    let status = if loss == 0.0 && burst == 0 && jit < 25.0 {
        "VERIFIED"
    } else if loss <= 25.0 && burst <= 1 {
        "UNSTABLE"
    } else {
        "THROTTLED"
    };
    BurstVerifyRow {
        id: row.id.clone(),
        name: row.name.clone(),
        status: status.into(),
        avg_ms: (avg * 10.0).round() / 10.0,
        p95_ms: (p95 * 10.0).round() / 10.0,
        jitter_ms: (jit * 10.0).round() / 10.0,
        loss_pct: (loss * 10.0).round() / 10.0,
        burst_loss: burst,
    }
}

/// #8 Per-Server History Series & Consistent Stable detection
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerHistoryPoint {
    pub timestamp: String,
    pub isp: String,
    pub port: u16,
    pub ping_ms: f64,
    pub avg_ms: f64,
    pub jitter_ms: f64,
    pub loss_pct: f64,
    pub grade: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerHistoryReport {
    pub ip: String,
    pub name: String,
    pub points: Vec<ServerHistoryPoint>,
    pub appearances: usize,
    pub avg_ping_ms: f64,
    pub avg_loss_pct: f64,
    pub consistent_stable: bool,
}

pub fn compute_server_history(history: &[HistoryEntry], ip: &str, fallback_name: &str) -> ServerHistoryReport {
    let mut points = Vec::new();
    let mut latest_name = fallback_name.to_string();
    // history is newest-first; iterate oldest-first for chronological chart
    for h in history.iter().rev() {
        if let Some(t) = h.top5.iter().find(|x| x.ip == ip) {
            latest_name = t.name.clone();
            points.push(ServerHistoryPoint {
                timestamp: h.timestamp.clone(),
                isp: h.isp.clone(),
                port: t.port,
                ping_ms: t.ping_ms,
                avg_ms: t.avg_ms,
                jitter_ms: t.jitter_ms,
                loss_pct: t.loss_pct,
                grade: t.grade.clone(),
            });
        }
    }
    let appearances = points.len();
    let avg_ping = if appearances > 0 {
        (points.iter().map(|p| p.ping_ms).sum::<f64>() / appearances as f64 * 10.0).round() / 10.0
    } else {
        0.0
    };
    let avg_loss = if appearances > 0 {
        (points.iter().map(|p| p.loss_pct).sum::<f64>() / appearances as f64 * 10.0).round() / 10.0
    } else {
        0.0
    };
    let min_p = points.iter().map(|p| p.ping_ms).fold(f64::INFINITY, f64::min);
    let max_p = points.iter().map(|p| p.ping_ms).fold(0.0f64, f64::max);
    let consistent_stable = appearances >= 3 && avg_loss <= 10.0 && (max_p - min_p) <= 65.0;
    ServerHistoryReport {
        ip: ip.to_string(),
        name: latest_name,
        points,
        appearances,
        avg_ping_ms: avg_ping,
        avg_loss_pct: avg_loss,
        consistent_stable,
    }
}

pub fn compute_consistent_ips(history: &[HistoryEntry]) -> Vec<String> {
    let mut by_ip: HashMap<String, Vec<(f64, f64)>> = HashMap::new();
    for h in history.iter().take(60) {
        let mut seen_here = HashSet::new();
        for t in &h.top5 {
            if seen_here.insert(t.ip.clone()) {
                by_ip.entry(t.ip.clone()).or_default().push((t.ping_ms, t.loss_pct));
            }
        }
    }
    by_ip
        .into_iter()
        .filter(|(_, v)| {
            if v.len() < 3 {
                return false;
            }
            let avg_loss = v.iter().map(|(_, l)| *l).sum::<f64>() / v.len() as f64;
            let min_p = v.iter().map(|(p, _)| *p).fold(f64::INFINITY, f64::min);
            let max_p = v.iter().map(|(p, _)| *p).fold(0.0f64, f64::max);
            avg_loss <= 10.0 && (max_p - min_p) <= 65.0
        })
        .map(|(ip, _)| ip)
        .collect()
}

/// #14 Side-by-Side ISP Comparison Matrix
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IspServerCell {
    pub avg_ms: f64,
    pub best_port: u16,
    pub samples: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IspMatrixRow {
    pub ip: String,
    pub name: String,
    pub country: String,
    pub best_isp: String,
    pub cells: HashMap<String, IspServerCell>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IspComparisonMatrix {
    pub isps: Vec<String>,
    pub rows: Vec<IspMatrixRow>,
}

pub fn compute_isp_comparison_matrix(history: &[HistoryEntry]) -> IspComparisonMatrix {
    let mut isp_set = HashSet::new();
    let mut srv_meta: HashMap<String, (String, String)> = HashMap::new();
    // (ip -> (isp -> Vec<(ping_ms, port)>))
    let mut grid: HashMap<String, HashMap<String, Vec<(f64, u16)>>> = HashMap::new();

    for h in history.iter().take(120) {
        if h.isp.trim().is_empty() {
            continue;
        }
        isp_set.insert(h.isp.clone());
        for t in &h.top5 {
            srv_meta
                .entry(t.ip.clone())
                .or_insert_with(|| (t.name.clone(), t.country.clone()));
            grid.entry(t.ip.clone())
                .or_default()
                .entry(h.isp.clone())
                .or_default()
                .push((t.ping_ms, t.port));
        }
    }

    let mut isps: Vec<String> = isp_set.into_iter().collect();
    isps.sort();

    let mut rows: Vec<IspMatrixRow> = grid
        .into_iter()
        .map(|(ip, by_isp)| {
            let (name, country) = srv_meta
                .get(&ip)
                .cloned()
                .unwrap_or_else(|| (ip.clone(), "Unknown".into()));
            let mut cells = HashMap::new();
            let mut best_isp = String::new();
            let mut best_ms = f64::INFINITY;
            for (isp, vals) in by_isp {
                let avg = (vals.iter().map(|(p, _)| *p).sum::<f64>() / vals.len() as f64 * 10.0).round() / 10.0;
                let bp = vals
                    .iter()
                    .min_by(|a, b| a.0.partial_cmp(&b.0).unwrap_or(std::cmp::Ordering::Equal))
                    .map(|(_, port)| *port)
                    .unwrap_or(443);
                if avg < best_ms {
                    best_ms = avg;
                    best_isp = isp.clone();
                }
                cells.insert(
                    isp,
                    IspServerCell {
                        avg_ms: avg,
                        best_port: bp,
                        samples: vals.len(),
                    },
                );
            }
            IspMatrixRow {
                ip,
                name,
                country,
                best_isp,
                cells,
            }
        })
        .collect();

    rows.sort_by(|a, b| {
        b.cells
            .len()
            .cmp(&a.cells.len())
            .then_with(|| a.name.cmp(&b.name))
    });
    rows.truncate(40);
    IspComparisonMatrix { isps, rows }
}

/// #9 Real In-Tunnel Speed Benchmark result row
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TunnelBenchRow {
    pub id: String,
    pub name: String,
    pub ip: String,
    pub port: u16,
    pub handshake_ok: bool,
    pub dl_mbps: f64,
    pub ul_mbps: f64,
    pub colo: String,
    pub exit_ip: String,
    pub note: String,
}

pub fn rank_tunnel_benchmarks(mut rows: Vec<TunnelBenchRow>) -> Vec<TunnelBenchRow> {
    rows.sort_by(|a, b| {
        (!a.handshake_ok)
            .cmp(&(!b.handshake_ok))
            .then_with(|| b.dl_mbps.partial_cmp(&a.dl_mbps).unwrap_or(std::cmp::Ordering::Equal))
            .then_with(|| b.ul_mbps.partial_cmp(&a.ul_mbps).unwrap_or(std::cmp::Ordering::Equal))
    });
    rows
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::HistoryTopEntry;

    #[test]
    fn test_history_series_isp_matrix_and_tunnel_bench_rank() {
        let make_h = |ts: &str, isp: &str, p1: f64, p2: f64| HistoryEntry {
            timestamp: ts.into(),
            hour: 12,
            isp: isp.into(),
            country_filter: String::new(),
            awg_enabled: false,
            elapsed_s: 2.0,
            answered_combos: 2,
            total_combos: 2,
            reachable_locations: 2,
            port_summary: HashMap::new(),
            top5: vec![
                HistoryTopEntry {
                    score: 94.0, grade: "S+".into(), ping_ms: p1, avg_ms: p1, p95_ms: p1 + 3.0,
                    jitter_ms: 1.5, loss_pct: 0.0, port: 443, name: "DE-1".into(), country: "Germany".into(), ip: "1.1.1.1".into(),
                },
                HistoryTopEntry {
                    score: 80.0, grade: "A".into(), ping_ms: p2, avg_ms: p2, p95_ms: p2 + 10.0,
                    jitter_ms: 4.0, loss_pct: 0.0, port: 51820, name: "NL-1".into(), country: "Netherlands".into(), ip: "2.2.2.2".into(),
                },
            ],
        };
        let hist = vec![
            make_h("2026-12-17 12:00:00", "Irancell", 42.0, 75.0),
            make_h("2026-12-17 11:00:00", "MCI", 58.0, 62.0),
            make_h("2026-12-17 10:00:00", "Wi-Fi", 40.0, 80.0),
        ];
        let rep = compute_server_history(&hist, "1.1.1.1", "DE-1");
        assert_eq!(rep.appearances, 3);
        assert!(rep.consistent_stable);
        assert!(compute_consistent_ips(&hist).contains(&"1.1.1.1".to_string()));

        let mat = compute_isp_comparison_matrix(&hist);
        assert_eq!(mat.isps.len(), 3);
        let de_row = mat.rows.iter().find(|r| r.ip == "1.1.1.1").unwrap();
        assert_eq!(de_row.best_isp, "Wi-Fi");

        let ranked = rank_tunnel_benchmarks(vec![
            TunnelBenchRow { id: "a".into(), name: "A".into(), ip: "1.1.1.1".into(), port: 443, handshake_ok: true, dl_mbps: 18.5, ul_mbps: 5.0, colo: "FRA".into(), exit_ip: "1.1.1.1".into(), note: "OK".into() },
            TunnelBenchRow { id: "b".into(), name: "B".into(), ip: "2.2.2.2".into(), port: 443, handshake_ok: true, dl_mbps: 64.2, ul_mbps: 20.0, colo: "AMS".into(), exit_ip: "2.2.2.2".into(), note: "OK".into() },
            TunnelBenchRow { id: "c".into(), name: "C".into(), ip: "3.3.3.3".into(), port: 443, handshake_ok: false, dl_mbps: 0.0, ul_mbps: 0.0, colo: "-".into(), exit_ip: "-".into(), note: "FAIL".into() },
        ]);
        assert_eq!(ranked[0].id, "b");
        assert_eq!(ranked[2].id, "c");
    }
}
