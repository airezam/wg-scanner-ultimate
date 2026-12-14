use ipnet::IpNet;
use rand::seq::SliceRandom;
use rand::Rng;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::net::UdpSocket;

use crate::constants::{AppSettings, AwgParams, DEEP_SINGLE_SERVER_PORTS, DEFAULT_PORTS};
use crate::crypto::{
    decode_key32, finish_initiation_with_hash, precompute_server_state, verify_handshake_response,
    x25519_pubkey, AwgConfig, WgServerState,
};
use crate::importer::WgServer;
use crate::storage::{is_blacklisted, HistoryEntry};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortStat {
    pub replied: usize,
    pub sent: usize,
    pub total: usize,
    pub best_ms: Option<f64>,
    pub avg_ms: Option<f64>,
    pub skipped: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ForensicsCounts {
    pub verified: usize,
    pub cookie: usize,
    pub spoofed: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanRow {
    pub id: String,
    pub score: f64,
    pub rank_grade: String,
    pub mos: f64,
    pub gaming_badge: String,
    pub crypto_status: String,
    pub trust_pct: u32,
    pub ping_ms: f64,
    pub avg_ms: f64,
    pub p50_ms: f64,
    pub p95_ms: f64,
    pub p99_ms: f64,
    pub jitter_ms: f64,
    pub loss_pct: f64,
    pub burst_loss: usize,
    pub tested: bool,
    pub port: u16,
    pub name: String,
    pub location: String,
    pub country: String,
    pub ip: String,
    pub favorite: bool,
    pub blacklisted: bool,
    pub awg_used: bool,
    #[serde(default)]
    pub extra_open_ports: usize,
    pub server: WgServer,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanResult {
    pub cancelled: bool,
    pub elapsed_s: f64,
    pub total_servers: usize,
    pub ports: Vec<u16>,
    pub port_stats: HashMap<u16, PortStat>,
    pub rows: Vec<ScanRow>,
    pub answered_combos: usize,
    pub total_combos: usize,
    pub reachable_locations: usize,
    pub awg_enabled: bool,
    pub forensics: ForensicsCounts,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LiveHitEvent {
    pub ping_ms: f64,
    pub port: u16,
    pub name: String,
    pub country: String,
    pub ip: String,
    pub crypto_status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LiveStatsEvent {
    pub pct: f64,
    pub msg: String,
    pub pps: f64,
    pub eta_s: f64,
    pub hits: usize,
    pub verified: usize,
    pub cookie: usize,
    pub spoofed: usize,
}

pub fn compute_percentile(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    if sorted.len() == 1 {
        return sorted[0];
    }
    let idx = (sorted.len() - 1) as f64 * (p / 100.0);
    let lo = idx.floor() as usize;
    let hi = idx.ceil() as usize;
    if lo == hi {
        sorted[lo]
    } else {
        sorted[lo] + (sorted[hi] - sorted[lo]) * (idx - lo as f64)
    }
}

pub fn compute_trimmed_mean(samples: &[f64]) -> f64 {
    if samples.is_empty() {
        return 0.0;
    }
    let mut s = samples.to_vec();
    s.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    if s.len() < 4 {
        return s.iter().sum::<f64>() / s.len() as f64;
    }
    let q1 = compute_percentile(&s, 25.0);
    let q3 = compute_percentile(&s, 75.0);
    let iqr = q3 - q1;
    let lo = q1 - 1.5 * iqr;
    let hi = q3 + 1.5 * iqr;
    let filtered: Vec<f64> = s.iter().copied().filter(|&x| x >= lo && x <= hi).collect();
    if filtered.is_empty() {
        s.iter().sum::<f64>() / s.len() as f64
    } else {
        filtered.iter().sum::<f64>() / filtered.len() as f64
    }
}

pub fn compute_rfc3550_jitter(ordered: &[f64]) -> f64 {
    if ordered.len() < 2 {
        return 0.0;
    }
    let mut j = 0.0;
    for w in ordered.windows(2) {
        let d = (w[1] - w[0]).abs();
        j += (d - j) / 16.0;
    }
    let mean_diff: f64 = ordered.windows(2).map(|w| (w[1] - w[0]).abs()).sum::<f64>()
        / (ordered.len() - 1) as f64;
    (j * 0.4 + mean_diff * 0.6).max(0.0)
}

pub fn compute_burst_loss(received_flags: &[bool]) -> usize {
    let mut cur = 0usize;
    let mut best = 0usize;
    for &ok in received_flags {
        if ok {
            cur = 0;
        } else {
            cur += 1;
            best = best.max(cur);
        }
    }
    best
}

pub fn compute_mos_score(avg_ms: f64, jitter_ms: f64, loss_pct: f64) -> f64 {
    let eff = avg_ms + jitter_ms * 2.0 + 10.0;
    let mut r = if eff < 160.0 {
        93.2 - eff / 40.0
    } else {
        93.2 - (eff - 120.0) / 10.0
    };
    r = (r - loss_pct * 2.5).clamp(0.0, 100.0);
    let mos = if r <= 0.0 {
        1.0
    } else if r >= 100.0 {
        4.5
    } else {
        1.0 + 0.035 * r + r * (r - 60.0) * (100.0 - r) * 7e-6
    };
    ((mos.clamp(1.0, 4.5)) * 100.0).round() / 100.0
}

pub fn gaming_readiness_badge(mos: f64, p99: f64, burst: usize, loss: f64, tested: bool) -> String {
    if !tested {
        return String::new();
    }
    if mos >= 4.15 && p99 < 110.0 && burst == 0 && loss == 0.0 {
        "🏆 ESPORTS".into()
    } else if mos >= 3.65 && p99 < 165.0 && burst <= 1 && loss <= 10.0 {
        "🎮 PLAYABLE".into()
    } else {
        "⚠ SPIKY".into()
    }
}

#[allow(clippy::too_many_arguments)]
pub fn compute_quality_score(
    avg_ms: f64,
    jitter_ms: f64,
    loss_pct: f64,
    tested: bool,
    preset: &str,
    hist_bonus: f64,
    p95_ms: f64,
    burst_loss: usize,
    crypto_status: &str,
    trust_pct: u32,
) -> (f64, String) {
    let spike = (p95_ms - avg_ms).max(0.0);
    let (ping_pen, jit_pen, spike_pen, loss_pen) = if preset == "Gaming" {
        (
            avg_ms * 0.24,
            jitter_ms * 2.2,
            spike * 0.65,
            loss_pct * 2.4 + burst_loss as f64 * 14.0,
        )
    } else if preset == "Strict Censorship" {
        (
            avg_ms * 0.14,
            jitter_ms * 1.0,
            spike * 0.25,
            loss_pct * 1.4 + burst_loss as f64 * 6.0,
        )
    } else {
        (
            avg_ms * 0.20,
            jitter_ms * 1.5,
            spike * 0.40,
            loss_pct * 1.8 + burst_loss as f64 * 8.0,
        )
    };

    let crypto_pen = match crypto_status {
        "SPOOFED" => 65.0,
        "COOKIE" => 8.0,
        _ => 0.0,
    };
    let trust_bonus = if trust_pct >= 50 {
        ((trust_pct as f64 / 100.0) * 3.5).min(3.5)
    } else {
        0.0
    };
    let untested_pen = if tested { 0.0 } else { 4.0 };
    let score = (100.0 - ping_pen - jit_pen - spike_pen - loss_pen - untested_pen - crypto_pen
        + hist_bonus
        + trust_bonus)
        .clamp(0.0, 100.0);

    let grade = if crypto_status == "SPOOFED" {
        "FAKE"
    } else if score >= 88.0 {
        "S+"
    } else if score >= 78.0 {
        "A+"
    } else if score >= 68.0 {
        "A"
    } else if score >= 52.0 {
        "B"
    } else {
        "C"
    };
    ((score * 10.0).round() / 10.0, grade.into())
}

fn compute_historical_trust(history: &[HistoryEntry]) -> HashMap<String, u32> {
    let mut seen: HashMap<String, usize> = HashMap::new();
    let sample = &history[..history.len().min(40)];
    if sample.is_empty() {
        return HashMap::new();
    }
    for h in sample {
        let mut uniq = HashSet::new();
        for t in &h.top5 {
            if uniq.insert(t.ip.clone()) {
                *seen.entry(t.ip.clone()).or_insert(0) += 1;
            }
        }
    }
    let denom = sample.len().clamp(1, 10) as f64;
    seen.into_iter()
        .map(|(ip, c)| (ip, (((c as f64 / denom) * 100.0).round() as u32).min(100)))
        .collect()
}

pub fn smart_order_ports(ports: &[u16], history: &[HistoryEntry], isp: &str) -> Vec<u16> {
    if history.is_empty() || ports.len() <= 1 {
        return ports.to_vec();
    }
    let cur_hr = chrono::Local::now().format("%H").to_string().parse::<i32>().unwrap_or(12);
    let mut scores: HashMap<u16, f64> = ports.iter().map(|&p| (p, 0.0)).collect();
    for h in history.iter().take(60) {
        let isp_w = if h.isp == isp { 2.5 } else { 0.5 };
        let hd = (h.hour as i32 - cur_hr).abs();
        let hr_w = if hd <= 2 || hd >= 22 { 1.5 } else { 1.0 };
        for &p in ports {
            if let Some(st) = h.port_summary.get(&p.to_string()) {
                let rate = st.replied as f64 / st.total.max(1) as f64;
                *scores.entry(p).or_insert(0.0) += rate * isp_w * hr_w;
            }
        }
    }
    let mut indexed: Vec<(usize, u16)> = ports.iter().copied().enumerate().collect();
    indexed.sort_by(|a, b| {
        let sa = scores.get(&a.1).copied().unwrap_or(0.0);
        let sb = scores.get(&b.1).copied().unwrap_or(0.0);
        sb.partial_cmp(&sa)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.0.cmp(&b.0))
    });
    indexed.into_iter().map(|(_, p)| p).collect()
}

pub fn build_probe_state(default_priv: &str, srv: &WgServer) -> Result<WgServerState, String> {
    let priv_b = decode_key32(srv.privkey.as_deref().unwrap_or(default_priv))?;
    let pub_b = x25519_pubkey(&priv_b);
    let resp_pub_b = decode_key32(&srv.pubkey)?;
    let psk_b = srv.psk.as_deref().and_then(|k| decode_key32(k).ok());
    Ok(precompute_server_state(&priv_b, &pub_b, &resp_pub_b, psk_b))
}

pub async fn probe_single_handshake(
    default_priv: &str,
    srv: &WgServer,
    port: u16,
    timeout_s: f64,
    awg: &AwgConfig,
) -> (Option<f64>, String) {
    let Ok(state) = build_probe_state(default_priv, srv) else {
        return (None, "ERROR".into());
    };
    let Ok(ip) = srv.ip.parse::<IpAddr>() else {
        return (None, "ERROR".into());
    };
    let bind_addr = if ip.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" };
    let Ok(sock) = UdpSocket::bind(bind_addr).await else {
        return (None, "ERROR".into());
    };
    let dest = SocketAddr::new(ip, port);
    let mut idx = [0u8; 4];
    rand::thread_rng().fill(&mut idx);
    let ts_ns = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let (pkt, hi_m1) = finish_initiation_with_hash(&state, idx, ts_ns, awg);

    let t0 = Instant::now();
    for pre in awg.make_pre_packets(u32::from_le_bytes(idx)) {
        let _ = sock.send_to(&pre, dest).await;
    }
    if sock.send_to(&pkt, dest).await.is_err() {
        return (None, "ERROR".into());
    }

    let deadline = Instant::now() + Duration::from_secs_f64(timeout_s.max(0.2));
    let mut buf = [0u8; 2048];
    loop {
        let now = Instant::now();
        if now >= deadline {
            return (None, "TIMEOUT".into());
        }
        match tokio::time::timeout(deadline - now, sock.recv_from(&mut buf)).await {
            Ok(Ok((n, _))) => {
                let rtt = t0.elapsed().as_secs_f64() * 1000.0;
                if let Some((r_idx, kind, body)) = awg.parse_response(&buf[..n]) {
                    if r_idx == idx {
                        let st = if kind == "cookie" {
                            "COOKIE"
                        } else if verify_handshake_response(&state, &hi_m1, body) {
                            "VERIFIED"
                        } else {
                            "SPOOFED"
                        };
                        return (Some((rtt * 10.0).round() / 10.0), st.into());
                    }
                }
            }
            _ => return (None, "TIMEOUT".into()),
        }
    }
}

enum PendingEntry {
    Phase1 {
        srv_idx: usize,
        port: u16,
        sent_at: Instant,
        hi_m1: [u8; 32],
    },
    Phase2 {
        kp: (usize, u16),
        probe_idx: usize,
        sent_at: Instant,
    },
}

#[derive(Clone)]
struct Phase1Hit {
    rtt_ms: f64,
    port: u16,
    srv_idx: usize,
    crypto_status: String,
}

#[allow(clippy::too_many_arguments)]
pub async fn run_scan_engine<FH, FS>(
    default_priv: &str,
    servers: &[WgServer],
    settings: &AppSettings,
    history: &[HistoryEntry],
    cancel: Arc<AtomicBool>,
    pause: Arc<AtomicBool>,
    on_hit: FH,
    on_stats: FS,
) -> ScanResult
where
    FH: Fn(LiveHitEvent) + Send + Sync + 'static,
    FS: Fn(LiveStatsEvent) + Send + Sync + 'static,
{
    let start_total = Instant::now();
    let preset = settings.preset.as_str();
    let mut ports = if settings.ports.is_empty() {
        DEFAULT_PORTS.to_vec()
    } else {
        settings.ports.clone()
    };
    if settings.smart_port_priority && !history.is_empty() {
        ports = smart_order_ports(&ports, history, &settings.isp_name);
    }

    let mut rate_pps = settings.rate_pps.max(10);
    let mut timeout_s = settings.timeout_s.max(0.5);
    let mut fast_skip = settings.fast_skip;
    let fast_skip_after = settings.fast_skip_after.max(5);
    let mut stability_test = settings.stability_test;
    let stability_top_n = settings.stability_top_n.max(1);
    let mut stability_probes = settings.stability_probes.max(1);
    let stealth_pacing = settings.stealth_pacing;
    let native_ports = settings.native_endpoint_ports;
    let awg = Arc::new(AwgConfig::from_params(settings.awg_enabled, &settings.awg_params));

    if preset == "Strict Censorship" {
        rate_pps = rate_pps.min(100);
        fast_skip = false;
        timeout_s = timeout_s.max(3.2);
    } else if preset == "Gaming" {
        stability_test = true;
        stability_probes = stability_probes.max(7);
    }

    let trust_map = compute_historical_trust(history);
    let mut hist_port_counts: HashMap<u16, usize> = HashMap::new();
    for h in history.iter().take(30) {
        if h.isp == settings.isp_name {
            for t in &h.top5 {
                *hist_port_counts.entry(t.port).or_insert(0) += 1;
            }
        }
    }

    on_stats(LiveStatsEvent {
        pct: 2.0,
        msg: format!("Precomputing Rust Noise_IKpsk2 keys for {} targets...", servers.len()),
        pps: 0.0,
        eta_s: 0.0,
        hits: 0,
        verified: 0,
        cookie: 0,
        spoofed: 0,
    });

    // Precompute cryptographic state once per server (stratified across countries for smart fast-skip!)
    let mut by_country: HashMap<String, Vec<(WgServer, WgServerState)>> = HashMap::new();
    let mut state_cache: HashMap<(String, String, String), WgServerState> = HashMap::new();
    for s in servers {
        if cancel.load(Ordering::Relaxed) {
            break;
        }
        let pk_s = s.privkey.as_deref().unwrap_or(default_priv).to_string();
        let psk_s = s.psk.clone().unwrap_or_default();
        let ck = (pk_s.clone(), s.pubkey.clone(), psk_s);
        let st = if let Some(cached) = state_cache.get(&ck) {
            cached.clone()
        } else {
            let Ok(st) = build_probe_state(default_priv, s) else {
                continue;
            };
            state_cache.insert(ck, st.clone());
            st
        };
        by_country.entry(s.country.clone()).or_default().push((s.clone(), st));
    }

    // Round-robin stratify across countries (O(1) pop_front via VecDeque)
    let mut scan_order: Vec<(WgServer, WgServerState)> = Vec::with_capacity(servers.len());
    let mut buckets: Vec<std::collections::VecDeque<(WgServer, WgServerState)>> = by_country
        .into_values()
        .map(std::collections::VecDeque::from)
        .collect();
    let mut progressed = true;
    while progressed {
        progressed = false;
        for b in &mut buckets {
            if let Some(item) = b.pop_front() {
                scan_order.push(item);
                progressed = true;
            }
        }
    }

    if scan_order.is_empty() || cancel.load(Ordering::Relaxed) {
        return ScanResult {
            cancelled: cancel.load(Ordering::Relaxed),
            elapsed_s: start_total.elapsed().as_secs_f64(),
            total_servers: 0,
            ports,
            port_stats: HashMap::new(),
            rows: Vec::new(),
            answered_combos: 0,
            total_combos: 0,
            reachable_locations: 0,
            awg_enabled: awg.enabled,
            forensics: ForensicsCounts { verified: 0, cookie: 0, spoofed: 0 },
        };
    }

    let scan_order = Arc::new(scan_order);

    // Track native endpoint ports if enabled
    let mut native_pairs: Vec<(usize, u16)> = Vec::new();
    let mut all_tracked_ports = ports.clone();
    let mut native_extra_ports: HashSet<u16> = HashSet::new();
    if native_ports {
        for (i, (srv, _)) in scan_order.iter().enumerate() {
            if let Some(dp) = srv.default_port {
                if !ports.contains(&dp) {
                    native_pairs.push((i, dp));
                    if native_extra_ports.insert(dp) {
                        all_tracked_ports.push(dp);
                    }
                }
            }
        }
    }

    // Bind 4 IPv4 UDP sockets + optional IPv6 socket for high-throughput async scanning
    let mut socks4 = Vec::new();
    for _ in 0..4 {
        if let Ok(s) = UdpSocket::bind("0.0.0.0:0").await {
            socks4.push(Arc::new(s));
        }
    }
    let has_v6 = scan_order.iter().any(|(s, _)| s.ip_version == 6 || s.ip.contains(':'));
    let sock6 = if has_v6 {
        UdpSocket::bind("[::]:0").await.ok().map(Arc::new)
    } else {
        None
    };

    if socks4.is_empty() && sock6.is_none() {
        return ScanResult {
            cancelled: true,
            elapsed_s: start_total.elapsed().as_secs_f64(),
            total_servers: scan_order.len(),
            ports,
            port_stats: HashMap::new(),
            rows: Vec::new(),
            answered_combos: 0,
            total_combos: 0,
            reachable_locations: 0,
            awg_enabled: awg.enabled,
            forensics: ForensicsCounts { verified: 0, cookie: 0, spoofed: 0 },
        };
    }

    type Phase2RttMap = HashMap<(usize, u16), HashMap<usize, f64>>;
    let pending: Arc<Mutex<HashMap<[u8; 4], PendingEntry>>> = Arc::new(Mutex::new(HashMap::new()));
    let p1_hits: Arc<Mutex<Vec<Phase1Hit>>> = Arc::new(Mutex::new(Vec::new()));
    let p2_rtts: Arc<Mutex<Phase2RttMap>> = Arc::new(Mutex::new(HashMap::new()));
    let port_hits: Arc<Mutex<HashMap<u16, usize>>> = Arc::new(Mutex::new(HashMap::new()));
    let ver_cnt = Arc::new(AtomicUsize::new(0));
    let cok_cnt = Arc::new(AtomicUsize::new(0));
    let spf_cnt = Arc::new(AtomicUsize::new(0));
    let stop_rx = Arc::new(AtomicBool::new(false));
    let on_hit = Arc::new(on_hit);

    // Spawn async receiver tasks per UDP socket
    let mut rx_handles = Vec::new();
    let mut all_rx_socks = socks4.clone();
    if let Some(ref s6) = sock6 {
        all_rx_socks.push(s6.clone());
    }
    for sock in all_rx_socks {
        let pending_c = pending.clone();
        let p1_c = p1_hits.clone();
        let p2_c = p2_rtts.clone();
        let ph_c = port_hits.clone();
        let scan_c = scan_order.clone();
        let awg_c = awg.clone();
        let stop_c = stop_rx.clone();
        let vc = ver_cnt.clone();
        let cc = cok_cnt.clone();
        let sc = spf_cnt.clone();
        let hit_cb = on_hit.clone();

        rx_handles.push(tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while !stop_c.load(Ordering::Relaxed) {
                match tokio::time::timeout(Duration::from_millis(60), sock.recv_from(&mut buf)).await {
                    Ok(Ok((n, _))) => {
                        let recv_at = Instant::now();
                        let Some((r_idx, kind, body)) = awg_c.parse_response(&buf[..n]) else {
                            continue;
                        };
                        let entry = pending_c.lock().unwrap().remove(&r_idx);
                        let Some(entry) = entry else {
                            continue;
                        };
                        match entry {
                            PendingEntry::Phase1 { srv_idx, port, sent_at, hi_m1 } => {
                                let rtt_ms = (recv_at - sent_at).as_secs_f64() * 1000.0;
                                let (srv, state) = &scan_c[srv_idx];
                                let c_status = if kind == "cookie" {
                                    cc.fetch_add(1, Ordering::Relaxed);
                                    "COOKIE"
                                } else if verify_handshake_response(state, &hi_m1, body) {
                                    vc.fetch_add(1, Ordering::Relaxed);
                                    "VERIFIED"
                                } else {
                                    sc.fetch_add(1, Ordering::Relaxed);
                                    "SPOOFED"
                                };
                                p1_c.lock().unwrap().push(Phase1Hit {
                                    rtt_ms,
                                    port,
                                    srv_idx,
                                    crypto_status: c_status.into(),
                                });
                                *ph_c.lock().unwrap().entry(port).or_insert(0) += 1;
                                hit_cb(LiveHitEvent {
                                    ping_ms: (rtt_ms * 10.0).round() / 10.0,
                                    port,
                                    name: srv.name.clone(),
                                    country: srv.country.clone(),
                                    ip: srv.ip.clone(),
                                    crypto_status: c_status.into(),
                                });
                            }
                            PendingEntry::Phase2 { kp, probe_idx, sent_at } => {
                                let rtt_ms = (recv_at - sent_at).as_secs_f64() * 1000.0;
                                p2_c.lock()
                                    .unwrap()
                                    .entry(kp)
                                    .or_default()
                                    .insert(probe_idx, rtt_ms);
                            }
                        }
                    }
                    _ => continue,
                }
            }
        }));
    }

    let total_combos = scan_order.len() * ports.len() + native_pairs.len();
    let mut sent_combos = 0usize;
    let mut skipped_ports: HashSet<u16> = HashSet::new();
    let mut port_sent_count: HashMap<u16, usize> = HashMap::new();
    let mut counter: u32 = rand::thread_rng().gen_range(1..0x0FFF_FFFF);
    let mut last_ts_ns: u128 = 0;
    let mut rr_idx = 0usize;
    let mut send_errors = 0usize;
    let mut cur_delay = Duration::from_secs_f64(1.0 / rate_pps as f64);
    let p1_start = Instant::now();
    let mut next_send_at = p1_start;
    let phase1_weight = if stability_test { 68.0 } else { 84.0 };

    let emit = |pct: f64, msg: String, sent_now: usize| {
        let el = p1_start.elapsed().as_secs_f64().max(0.1);
        let pps = sent_now as f64 / el;
        let rem = total_combos.saturating_sub(sent_now) as f64;
        let eta = rem / pps.max(1.0);
        let hits = p1_hits.lock().unwrap().len();
        on_stats(LiveStatsEvent {
            pct,
            msg,
            pps: (pps * 10.0).round() / 10.0,
            eta_s: (eta * 10.0).round() / 10.0,
            hits,
            verified: ver_cnt.load(Ordering::Relaxed),
            cookie: cok_cnt.load(Ordering::Relaxed),
            spoofed: spf_cnt.load(Ordering::Relaxed),
        });
    };

    macro_rules! wait_if_paused {
        () => {
            while pause.load(Ordering::Relaxed) && !cancel.load(Ordering::Relaxed) {
                tokio::time::sleep(Duration::from_millis(80)).await;
            }
        };
    }

    macro_rules! send_p1 {
        ($srv_idx:expr, $port:expr) => {{
            wait_if_paused!();
            if !cancel.load(Ordering::Relaxed) {
                let (srv, state) = &scan_order[$srv_idx];
                if let Ok(ip) = srv.ip.parse::<IpAddr>() {
                    let now_ns = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_nanos();
                    let ts_ns = if now_ns > last_ts_ns { now_ns } else { last_ts_ns + 1 };
                    last_ts_ns = ts_ns;
                    counter = counter.wrapping_add(1);
                    let idx_b = counter.to_le_bytes();
                    let (pkt, hi_m1) = finish_initiation_with_hash(state, idx_b, ts_ns, &awg);

                    if send_errors >= 5 {
                        cur_delay = (cur_delay * 135 / 100).min(Duration::from_millis(50));
                        send_errors = 0;
                    }
                    // Precision deadline pacing avoids Windows' 15.6ms sleep quantization wall!
                    let step_d = if stealth_pacing {
                        let f: f64 = rand::thread_rng().gen_range(0.65..=1.35);
                        Duration::from_secs_f64(cur_delay.as_secs_f64() * f)
                    } else {
                        cur_delay
                    };
                    next_send_at += step_d;
                    let now_i = Instant::now();
                    if next_send_at > now_i {
                        let wait = next_send_at - now_i;
                        if wait >= Duration::from_millis(12) {
                            tokio::time::sleep(wait).await;
                        }
                    } else if now_i - next_send_at > Duration::from_millis(150) {
                        next_send_at = now_i;
                    }

                    let sock_opt = if ip.is_ipv6() {
                        sock6.as_ref()
                    } else if !socks4.is_empty() {
                        let s = &socks4[rr_idx % socks4.len()];
                        rr_idx = rr_idx.wrapping_add(1);
                        Some(s)
                    } else {
                        None
                    };
                    if let Some(sock) = sock_opt {
                        let dest = SocketAddr::new(ip, $port);
                        let sent_at = Instant::now();
                        pending.lock().unwrap().insert(
                            idx_b,
                            PendingEntry::Phase1 {
                                srv_idx: $srv_idx,
                                port: $port,
                                sent_at,
                                hi_m1,
                            },
                        );
                        for pre in awg.make_pre_packets(counter) {
                            let _ = sock.send_to(&pre, dest).await;
                        }
                        if sock.send_to(&pkt, dest).await.is_ok() {
                            *port_sent_count.entry($port).or_insert(0) += 1;
                        } else {
                            send_errors += 1;
                            pending.lock().unwrap().remove(&idx_b);
                        }
                    }
                }
                sent_combos += 1;
            }
        }};
    }

    if stealth_pacing {
        let mut all_tasks: Vec<(usize, u16)> = Vec::with_capacity(total_combos);
        for &p in &ports {
            for i in 0..scan_order.len() {
                all_tasks.push((i, p));
            }
        }
        all_tasks.extend(native_pairs.iter().copied());
        all_tasks.shuffle(&mut rand::thread_rng());
        for (idx_t, (si, p)) in all_tasks.iter().copied().enumerate() {
            if cancel.load(Ordering::Relaxed) {
                break;
            }
            send_p1!(si, p);
            if idx_t % 12 == 0 || idx_t + 1 == all_tasks.len() {
                let pct = 12.0 + (sent_combos as f64 / total_combos.max(1) as f64) * phase1_weight;
                emit(pct, format!("Stealth Shuffle ({sent_combos}/{total_combos})"), sent_combos);
            }
        }
    } else {
        for &port in &ports {
            if cancel.load(Ordering::Relaxed) {
                break;
            }
            let can_skip = fast_skip && scan_order.len() > fast_skip_after;
            for si in 0..scan_order.len() {
                if cancel.load(Ordering::Relaxed) {
                    break;
                }
                send_p1!(si, port);
                if si % 12 == 0 || si + 1 == scan_order.len() {
                    let pct = 12.0 + (sent_combos as f64 / total_combos.max(1) as f64) * phase1_weight;
                    emit(pct, format!("Scanning wg:{port} ({}/{})", si + 1, scan_order.len()), sent_combos);
                }
                if can_skip && (si + 1) == fast_skip_after {
                    let grace = Instant::now() + Duration::from_millis(650);
                    while Instant::now() < grace && !cancel.load(Ordering::Relaxed) {
                        if port_hits.lock().unwrap().get(&port).copied().unwrap_or(0) > 0 {
                            break;
                        }
                        tokio::time::sleep(Duration::from_millis(40)).await;
                    }
                    if port_hits.lock().unwrap().get(&port).copied().unwrap_or(0) == 0 {
                        skipped_ports.insert(port);
                        sent_combos += scan_order.len() - (si + 1);
                        let pct = 12.0 + (sent_combos as f64 / total_combos.max(1) as f64) * phase1_weight;
                        emit(pct, format!("Fast-skipped dead port wg:{port}"), sent_combos);
                        break;
                    }
                }
            }
        }
        for &(si, dp) in &native_pairs {
            if cancel.load(Ordering::Relaxed) {
                break;
            }
            send_p1!(si, dp);
        }
    }

    if !cancel.load(Ordering::Relaxed) {
        emit(12.0 + phase1_weight, "Waiting for late replies...".into(), sent_combos);
        let wait_end = Instant::now() + Duration::from_secs_f64(timeout_s);
        while Instant::now() < wait_end && !cancel.load(Ordering::Relaxed) {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    let mut p1_snap = p1_hits.lock().unwrap().clone();
    p1_snap.sort_by(|a, b| {
        let rank = |s: &str| match s {
            "VERIFIED" => 0,
            "COOKIE" => 1,
            _ => 2,
        };
        rank(&a.crypto_status)
            .cmp(&rank(&b.crypto_status))
            .then_with(|| a.rtt_ms.partial_cmp(&b.rtt_ms).unwrap_or(std::cmp::Ordering::Equal))
    });

    // Phase 2: Precision Stability (IQR Trimmed Mean, RFC3550 Jitter, MOS, Burst Loss)
    let mut tested_keys: HashSet<(usize, u16)> = HashSet::new();
    if stability_test && !p1_snap.is_empty() && !cancel.load(Ordering::Relaxed) {
        let cands: Vec<Phase1Hit> = p1_snap
            .iter()
            .filter(|h| h.crypto_status != "SPOOFED")
            .take(stability_top_n)
            .cloned()
            .collect();
        for c in &cands {
            let kp = (c.srv_idx, c.port);
            tested_keys.insert(kp);
            p2_rtts.lock().unwrap().entry(kp).or_default().insert(0, c.rtt_ms);
        }

        for probe_i in 1..=stability_probes {
            wait_if_paused!();
            if cancel.load(Ordering::Relaxed) {
                break;
            }
            let pct = 80.0 + (probe_i as f64 / (stability_probes + 1) as f64) * 18.0;
            emit(
                pct,
                format!("Precision Stability round {probe_i}/{stability_probes} (Top {} — MOS/P95/Burst)...", cands.len()),
                sent_combos,
            );
            let r_start = Instant::now();
            for c in &cands {
                if cancel.load(Ordering::Relaxed) {
                    break;
                }
                let (srv, state) = &scan_order[c.srv_idx];
                if let Ok(ip) = srv.ip.parse::<IpAddr>() {
                    let now_ns = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_nanos();
                    let ts_ns = if now_ns > last_ts_ns { now_ns } else { last_ts_ns + 1 };
                    last_ts_ns = ts_ns;
                    counter = counter.wrapping_add(1);
                    let idx_b = counter.to_le_bytes();
                    let (pkt, _) = finish_initiation_with_hash(state, idx_b, ts_ns, &awg);
                    let sock_opt = if ip.is_ipv6() {
                        sock6.as_ref()
                    } else if !socks4.is_empty() {
                        let s = &socks4[rr_idx % socks4.len()];
                        rr_idx = rr_idx.wrapping_add(1);
                        Some(s)
                    } else {
                        None
                    };
                    if let Some(sock) = sock_opt {
                        let dest = SocketAddr::new(ip, c.port);
                        let sent_at = Instant::now();
                        pending.lock().unwrap().insert(
                            idx_b,
                            PendingEntry::Phase2 {
                                kp: (c.srv_idx, c.port),
                                probe_idx: probe_i,
                                sent_at,
                            },
                        );
                        for pre in awg.make_pre_packets(counter) {
                            let _ = sock.send_to(&pre, dest).await;
                        }
                        if sock.send_to(&pkt, dest).await.is_err() {
                            pending.lock().unwrap().remove(&idx_b);
                        }
                    }
                }
                tokio::time::sleep(Duration::from_millis(16)).await;
            }
            let elapsed_r = r_start.elapsed();
            if elapsed_r < Duration::from_millis(320) {
                tokio::time::sleep(Duration::from_millis(320) - elapsed_r).await;
            }
        }
        let wait_end = Instant::now() + Duration::from_millis(900);
        while Instant::now() < wait_end && !cancel.load(Ordering::Relaxed) {
            tokio::time::sleep(Duration::from_millis(40)).await;
        }
    }

    stop_rx.store(true, Ordering::Relaxed);
    for h in rx_handles {
        let _ = h.await;
    }

    let elapsed_s = start_total.elapsed().as_secs_f64();
    let mut by_port: HashMap<u16, Vec<f64>> = HashMap::new();
    let mut reachable_locations: HashSet<String> = HashSet::new();
    for hit in &p1_snap {
        by_port.entry(hit.port).or_default().push(hit.rtt_ms);
        reachable_locations.insert(scan_order[hit.srv_idx].0.location.clone());
    }

    let mut port_stats = HashMap::new();
    for &port in &all_tracked_ports {
        let rtts = by_port.get(&port).cloned().unwrap_or_default();
        let tot = if native_extra_ports.contains(&port) {
            port_sent_count.get(&port).copied().unwrap_or(1)
        } else {
            scan_order.len()
        }
        .max(1);
        let best_ms = rtts.iter().copied().reduce(f64::min);
        let avg_ms = if rtts.is_empty() {
            None
        } else {
            Some(rtts.iter().sum::<f64>() / rtts.len() as f64)
        };
        port_stats.insert(
            port,
            PortStat {
                replied: rtts.len(),
                sent: port_sent_count.get(&port).copied().unwrap_or(0),
                total: tot,
                best_ms,
                avg_ms,
                skipped: skipped_ports.contains(&port),
            },
        );
    }

    let total_probes = 1 + stability_probes;
    let fav_set: HashSet<&str> = settings.favorites.iter().map(|s| s.as_str()).collect();
    let p2_map = p2_rtts.lock().unwrap();
    let mut rows = Vec::with_capacity(p1_snap.len());

    for hit in p1_snap {
        let srv = &scan_order[hit.srv_idx].0;
        let kp = (hit.srv_idx, hit.port);
        let srv_id = format!("{}:{}", srv.ip, hit.port);
        let (min_ms, avg_ms, p50_ms, p95_ms, p99_ms, jitter_ms, loss_pct, burst_loss, tested) =
            if tested_keys.contains(&kp) {
                let rd = p2_map.get(&kp);
                let mut flags = Vec::with_capacity(total_probes);
                let mut ordered = Vec::new();
                for i in 0..total_probes {
                    if let Some(ms) = rd.and_then(|m| m.get(&i).copied()) {
                        flags.push(true);
                        ordered.push(ms);
                    } else {
                        flags.push(false);
                    }
                }
                if ordered.is_empty() {
                    ordered.push(hit.rtt_ms);
                }
                let mut sorted = ordered.clone();
                sorted.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
                let avg = compute_trimmed_mean(&ordered);
                let min = sorted[0];
                let p50 = compute_percentile(&sorted, 50.0);
                let p95 = compute_percentile(&sorted, 95.0);
                let p99 = compute_percentile(&sorted, 99.0);
                let jit = compute_rfc3550_jitter(&ordered);
                let loss = ((1.0 - ordered.len() as f64 / total_probes as f64) * 100.0).max(0.0);
                let burst = compute_burst_loss(&flags);
                (min, avg, p50, p95, p99, jit, loss, burst, true)
            } else {
                (hit.rtt_ms, hit.rtt_ms, hit.rtt_ms, hit.rtt_ms, hit.rtt_ms, 0.0, 0.0, 0, false)
            };

        let mos = compute_mos_score(avg_ms, jitter_ms, loss_pct);
        let g_badge = gaming_readiness_badge(mos, p99_ms, burst_loss, loss_pct, tested);
        let trust_pct = trust_map.get(&srv.ip).copied().unwrap_or(0);
        let h_bonus = (hist_port_counts.get(&hit.port).copied().unwrap_or(0) as f64 * 0.5).min(4.0);
        let (score, rank_grade) = compute_quality_score(
            avg_ms,
            jitter_ms,
            loss_pct,
            tested,
            preset,
            h_bonus,
            p95_ms,
            burst_loss,
            &hit.crypto_status,
            trust_pct,
        );
        let blacklisted = is_blacklisted(settings, &srv_id);
        let favorite = fav_set.contains(srv.ip.as_str()) || fav_set.contains(srv_id.as_str());
        rows.push(ScanRow {
            id: srv_id,
            score,
            rank_grade,
            mos,
            gaming_badge: g_badge,
            crypto_status: hit.crypto_status,
            trust_pct,
            ping_ms: (min_ms * 10.0).round() / 10.0,
            avg_ms: (avg_ms * 10.0).round() / 10.0,
            p50_ms: (p50_ms * 10.0).round() / 10.0,
            p95_ms: (p95_ms * 10.0).round() / 10.0,
            p99_ms: (p99_ms * 10.0).round() / 10.0,
            jitter_ms: (jitter_ms * 10.0).round() / 10.0,
            loss_pct: (loss_pct * 10.0).round() / 10.0,
            burst_loss,
            tested,
            port: hit.port,
            name: srv.name.clone(),
            location: srv.location.clone(),
            country: srv.country.clone(),
            ip: srv.ip.clone(),
            favorite,
            blacklisted,
            awg_used: awg.enabled,
            extra_open_ports: 0,
            server: srv.clone(),
        });
    }

    rows.sort_by(|a, b| {
        a.blacklisted
            .cmp(&b.blacklisted)
            .then_with(|| (a.crypto_status == "SPOOFED").cmp(&(b.crypto_status == "SPOOFED")))
            .then_with(|| b.score.partial_cmp(&a.score).unwrap_or(std::cmp::Ordering::Equal))
            .then_with(|| a.avg_ms.partial_cmp(&b.avg_ms).unwrap_or(std::cmp::Ordering::Equal))
    });

    let forensics = ForensicsCounts {
        verified: ver_cnt.load(Ordering::Relaxed),
        cookie: cok_cnt.load(Ordering::Relaxed),
        spoofed: spf_cnt.load(Ordering::Relaxed),
    };
    emit(
        100.0,
        format!(
            "Done in {:.1}s — {} replies ({} Verified, {} Cookie, {} Spoofed)",
            elapsed_s, rows.len(), forensics.verified, forensics.cookie, forensics.spoofed
        ),
        sent_combos,
    );

    ScanResult {
        cancelled: cancel.load(Ordering::Relaxed),
        elapsed_s: (elapsed_s * 10.0).round() / 10.0,
        total_servers: scan_order.len(),
        ports: all_tracked_ports,
        port_stats,
        answered_combos: rows.len(),
        rows,
        total_combos,
        reachable_locations: reachable_locations.len(),
        awg_enabled: awg.enabled,
        forensics,
    }
}

/// Smart 2-Stage CIDR / WARP Scanner: samples 4 IPs per /24 first, then deep-scans ONLY alive /24s!
pub async fn run_smart_cidr_scan<FH, FS>(
    default_priv: &str,
    targets: &[WgServer],
    settings: &AppSettings,
    cancel: Arc<AtomicBool>,
    pause: Arc<AtomicBool>,
    on_hit: FH,
    on_stats: FS,
) -> ScanResult
where
    FH: Fn(LiveHitEvent) + Send + Sync + Clone + 'static,
    FS: Fn(LiveStatsEvent) + Send + Sync + Clone + 'static,
{
    if targets.len() <= 160 || targets.iter().any(|t| t.ip_version == 6) {
        return run_scan_engine(default_priv, targets, settings, &[], cancel, pause, on_hit, on_stats).await;
    }

    let mut by_24: HashMap<String, Vec<WgServer>> = HashMap::new();
    for t in targets {
        let key = format!("{}/24", t.ip)
            .parse::<IpNet>()
            .map(|n| n.trunc().to_string())
            .unwrap_or_else(|_| "other".into());
        by_24.entry(key).or_default().push(t.clone());
    }
    if by_24.len() <= 1 {
        return run_scan_engine(default_priv, targets, settings, &[], cancel, pause, on_hit, on_stats).await;
    }

    let mut stage1_sample = Vec::new();
    {
        let mut rng = rand::thread_rng();
        for items in by_24.values() {
            let mut c = items.clone();
            c.shuffle(&mut rng);
            stage1_sample.extend(c.into_iter().take(4));
        }
    }

    let mut s1_set = settings.clone();
    s1_set.stability_test = false;
    s1_set.timeout_s = 1.4;
    let s1 = run_scan_engine(
        default_priv,
        &stage1_sample,
        &s1_set,
        &[],
        cancel.clone(),
        pause.clone(),
        on_hit.clone(),
        on_stats.clone(),
    )
    .await;
    if cancel.load(Ordering::Relaxed) || s1.rows.is_empty() {
        return s1;
    }

    let mut alive_nets = HashSet::new();
    for r in &s1.rows {
        if let Ok(n) = format!("{}/24", r.ip).parse::<IpNet>() {
            alive_nets.insert(n.trunc().to_string());
        }
    }
    let mut deep_targets = Vec::new();
    for net in alive_nets {
        if let Some(v) = by_24.remove(&net) {
            deep_targets.extend(v);
        }
    }
    run_scan_engine(default_priv, &deep_targets, settings, &[], cancel, pause, on_hit, on_stats).await
}

pub async fn run_single_server_port_matrix<FH, FS>(
    default_priv: &str,
    srv: &WgServer,
    settings: &AppSettings,
    cancel: Arc<AtomicBool>,
    pause: Arc<AtomicBool>,
    on_hit: FH,
    on_stats: FS,
) -> ScanResult
where
    FH: Fn(LiveHitEvent) + Send + Sync + 'static,
    FS: Fn(LiveStatsEvent) + Send + Sync + 'static,
{
    let mut s = settings.clone();
    s.ports = DEEP_SINGLE_SERVER_PORTS.to_vec();
    s.fast_skip = false;
    s.stealth_pacing = false;
    s.stability_test = true;
    s.stability_top_n = 12;
    s.stability_probes = 4;
    s.smart_port_priority = false;
    run_scan_engine(default_priv, std::slice::from_ref(srv), &s, &[], cancel, pause, on_hit, on_stats).await
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AwgTunerResult {
    pub name: String,
    pub awg_enabled: bool,
    pub awg_params: AwgParams,
    pub replied: usize,
    pub total: usize,
    pub rate_pct: f64,
    pub best_ms: Option<f64>,
}

pub async fn run_awg_auto_tuner(
    default_priv: &str,
    servers: &[WgServer],
    settings: &AppSettings,
) -> Vec<AwgTunerResult> {
    let sample = &servers[..servers.len().min(12)];
    let ports: Vec<u16> = settings.ports.iter().copied().take(4).collect();
    let profiles: Vec<(&str, bool, AwgParams)> = vec![
        ("Standard WG (No Obfuscation)", false, AwgParams { jc: "0".into(), jmin: "0".into(), jmax: "0".into(), ..AwgParams::default() }),
        ("AWG Light Junk (Standard WG Compatible)", true, AwgParams { jc: "3".into(), jmin: "40".into(), jmax: "70".into(), ..AwgParams::default() }),
        ("AWG 1.5 QUIC/HTTP3 Mimicry (I1 + Junk)", true, AwgParams { jc: "3".into(), jmin: "40".into(), jmax: "80".into(), i1: "<b 0xc30000000108><r 8><b 0x08><r 8><b 0x00><r 48>".into(), ..AwgParams::default() }),
        ("AWG 1.5 DNS Query Mimicry (I1 + Junk)", true, AwgParams { jc: "2".into(), jmin: "35".into(), jmax: "65".into(), i1: "<r 2><b 0x010000010000000000000a636c6f7564666c61726503636f6d0000010001>".into(), ..AwgParams::default() }),
        ("AWG Heavy Junk (Strict DPI)", true, AwgParams { jc: "6".into(), jmin: "50".into(), jmax: "120".into(), ..AwgParams::default() }),
        ("Custom User AWG (S1/S2/H1-H4/I1)", true, settings.awg_params.clone()),
    ];

    let mut out = Vec::new();
    let cancel = Arc::new(AtomicBool::new(false));
    let pause = Arc::new(AtomicBool::new(false));
    for (name, enabled, params) in profiles {
        let mut ts = settings.clone();
        ts.ports = if ports.is_empty() { vec![443, 53, 51820] } else { ports.clone() };
        ts.stability_test = false;
        ts.fast_skip = false;
        ts.native_endpoint_ports = false;
        ts.timeout_s = 1.5;
        ts.rate_pps = 140;
        ts.awg_enabled = enabled;
        ts.awg_params = params.clone();

        let res = run_scan_engine(default_priv, sample, &ts, &[], cancel.clone(), pause.clone(), |_| {}, |_| {}).await;
        let tot = res.total_combos.max(1);
        let rate = ((res.answered_combos as f64 / tot as f64) * 1000.0).round() / 10.0;
        out.push(AwgTunerResult {
            name: name.into(),
            awg_enabled: enabled,
            awg_params: params,
            replied: res.answered_combos,
            total: tot,
            rate_pct: rate,
            best_ms: res.rows.first().map(|r| r.ping_ms),
        });
    }
    out.sort_by(|a, b| {
        b.rate_pct
            .partial_cmp(&a.rate_pct)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| {
                a.best_ms
                    .unwrap_or(9999.0)
                    .partial_cmp(&b.best_ms.unwrap_or(9999.0))
                    .unwrap_or(std::cmp::Ordering::Equal)
            })
    });
    out
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeyAuditRow {
    pub index: usize,
    pub key_preview: String,
    pub server_count: usize,
    pub sample_name: String,
    pub verified: usize,
    pub cookie: usize,
    pub spoofed: usize,
    pub status: String,
}

pub async fn audit_account_keys(
    default_priv: &str,
    servers: &[WgServer],
    ports: &[u16],
    awg: &AwgConfig,
) -> Vec<KeyAuditRow> {
    let mut by_priv: HashMap<String, Vec<WgServer>> = HashMap::new();
    for s in servers {
        let pk = s.privkey.as_deref().unwrap_or(default_priv);
        if !pk.is_empty() {
            by_priv.entry(pk.to_string()).or_default().push(s.clone());
        }
    }
    let test_ports: Vec<u16> = if ports.is_empty() {
        vec![443, 51820, 2408]
    } else {
        ports.iter().copied().take(3).collect()
    };
    let mut out = Vec::new();
    for (idx, (pk, srvs)) in by_priv.into_iter().enumerate() {
        let mut verified = 0;
        let mut cookie = 0;
        let mut spoofed = 0;
        for s in srvs.iter().take(3) {
            for &p in &test_ports {
                let (_, st) = probe_single_handshake(&pk, s, p, 1.0, awg).await;
                if st == "VERIFIED" {
                    verified += 1;
                    break;
                } else if st == "COOKIE" {
                    cookie += 1;
                } else if st == "SPOOFED" {
                    spoofed += 1;
                }
            }
        }
        let status = if verified > 0 {
            "ACTIVE ✓"
        } else if cookie > 0 {
            "OVERLOADED ⚠"
        } else if spoofed > 0 {
            "SPOOFED ✕"
        } else {
            "EXPIRED / BLOCKED ✕"
        };
        let preview = if pk.len() >= 16 {
            format!("{}...{}", &pk[..10], &pk[pk.len() - 6..])
        } else {
            pk.clone()
        };
        out.push(KeyAuditRow {
            index: idx + 1,
            key_preview: preview,
            server_count: srvs.len(),
            sample_name: srvs.first().map(|s| s.name.clone()).unwrap_or_else(|| "-".into()),
            verified,
            cookie,
            spoofed,
            status: status.into(),
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_precision_metrics() {
        assert_eq!(compute_burst_loss(&[true, false, false, false, true, false]), 3);
        assert!((compute_trimmed_mean(&[40.0, 41.0, 42.0, 43.0, 420.0]) - 41.5).abs() < 0.2);
        assert!(compute_rfc3550_jitter(&[40.0, 42.0, 39.0, 45.0]) > 0.0);
        assert!(compute_mos_score(40.0, 2.0, 0.0) >= 4.2);
        assert!(compute_mos_score(260.0, 45.0, 20.0) < 2.5);
    }

    #[tokio::test]
    async fn test_live_loopback_udp_noise_scanner() {
        use crate::constants::{CONSTRUCTION, IDENTIFIER};
        use crate::crypto::{
            aead_decrypt, aead_encrypt, blake2s_hash, decode_key32, generate_wg_keypair, kdf1,
            kdf2, kdf3,
        };
        use x25519_dalek::{PublicKey, StaticSecret};

        fn mix_hash_local(h: &[u8; 32], data: &[u8]) -> [u8; 32] {
            let mut buf = Vec::with_capacity(32 + data.len());
            buf.extend_from_slice(h);
            buf.extend_from_slice(data);
            blake2s_hash(&buf)
        }

        let client_kp = generate_wg_keypair();
        let server_kp = generate_wg_keypair();
        let server_priv = StaticSecret::from(decode_key32(&server_kp.privkey).unwrap());
        let server_pub = PublicKey::from(&server_priv);

        // Bind a real local UDP responder socket (genuine Noise_IKpsk2 responder)
        let responder = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let good_port = responder.local_addr().unwrap().port();
        // Bind a spoofed DPI responder socket (echoes fake 92-byte Message 2)
        let spoof_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let spoof_port = spoof_sock.local_addr().unwrap().port();

        let srv_task = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let zero_nonce = [0u8; 12];
            for _ in 0..8 {
                if let Ok(Ok((n, src))) =
                    tokio::time::timeout(Duration::from_millis(900), responder.recv_from(&mut buf))
                        .await
                {
                    if n != 148 || u32::from_le_bytes(buf[0..4].try_into().unwrap()) != 1 {
                        continue;
                    }
                    let sender_idx = u32::from_le_bytes(buf[4..8].try_into().unwrap());
                    let mut c_ephem = [0u8; 32];
                    c_ephem.copy_from_slice(&buf[8..40]);
                    let c_ephem_pub = PublicKey::from(c_ephem);
                    let enc_static = &buf[40..88];
                    let enc_ts = &buf[88..116];

                    let c = blake2s_hash(CONSTRUCTION);
                    let mut h = mix_hash_local(&c, IDENTIFIER);
                    h = mix_hash_local(&h, server_pub.as_bytes());
                    let c = kdf1(&c, &c_ephem);
                    h = mix_hash_local(&h, &c_ephem);
                    let ss1 = server_priv.diffie_hellman(&c_ephem_pub);
                    let (c, k1) = kdf2(&c, ss1.as_bytes());
                    let Ok(c_static_vec) = aead_decrypt(&k1, &zero_nonce, enc_static, &h) else {
                        continue;
                    };
                    let mut c_static = [0u8; 32];
                    c_static.copy_from_slice(&c_static_vec);
                    h = mix_hash_local(&h, enc_static);
                    let ss2 = server_priv.diffie_hellman(&PublicKey::from(c_static));
                    let (c, k2) = kdf2(&c, ss2.as_bytes());
                    if aead_decrypt(&k2, &zero_nonce, enc_ts, &h).is_err() {
                        continue;
                    }
                    h = mix_hash_local(&h, enc_ts);

                    // Build authentic Message 2
                    let r_ephem = StaticSecret::from([9u8; 32]);
                    let r_ephem_pub = PublicKey::from(&r_ephem);
                    let c = kdf1(&c, r_ephem_pub.as_bytes());
                    h = mix_hash_local(&h, r_ephem_pub.as_bytes());
                    let c = kdf1(&c, r_ephem.diffie_hellman(&c_ephem_pub).as_bytes());
                    let c = kdf1(
                        &c,
                        r_ephem.diffie_hellman(&PublicKey::from(c_static)).as_bytes(),
                    );
                    let (_c, tau, k_resp) = kdf3(&c, &[0u8; 32]);
                    h = mix_hash_local(&h, &tau);
                    let enc_empty = aead_encrypt(&k_resp, &zero_nonce, &[], &h);

                    let mut resp = Vec::with_capacity(92);
                    resp.extend_from_slice(&2u32.to_le_bytes());
                    resp.extend_from_slice(&42u32.to_le_bytes());
                    resp.extend_from_slice(&sender_idx.to_le_bytes());
                    resp.extend_from_slice(r_ephem_pub.as_bytes());
                    resp.extend_from_slice(&enc_empty);
                    resp.extend_from_slice(&[0u8; 32]);
                    let _ = responder.send_to(&resp, src).await;
                }
            }
        });

        let spoof_task = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            for _ in 0..8 {
                if let Ok(Ok((n, src))) =
                    tokio::time::timeout(Duration::from_millis(900), spoof_sock.recv_from(&mut buf))
                        .await
                {
                    if n >= 8 {
                        let sender_idx = u32::from_le_bytes(buf[4..8].try_into().unwrap());
                        let mut fake = [0u8; 92];
                        fake[0..4].copy_from_slice(&2u32.to_le_bytes());
                        fake[8..12].copy_from_slice(&sender_idx.to_le_bytes());
                        let _ = spoof_sock.send_to(&fake, src).await;
                    }
                }
            }
        });

        let srv = WgServer {
            name: "Loopback-Test-DE".into(),
            location: "Germany".into(),
            country: "Germany".into(),
            ip: "127.0.0.1".into(),
            ip_version: 4,
            pubkey: server_kp.pubkey.clone(),
            privkey: Some(client_kp.privkey.clone()),
            psk: None,
            address: Some("10.0.0.2/32".into()),
            default_port: Some(good_port),
            raw_conf: None,
            has_awg: false,
        };

        let settings = AppSettings {
            ports: vec![good_port, spoof_port],
            stability_test: true,
            stability_probes: 3,
            timeout_s: 0.6,
            stealth_pacing: false,
            native_endpoint_ports: false,
            ..AppSettings::default()
        };

        let cancel = Arc::new(AtomicBool::new(false));
        let pause = Arc::new(AtomicBool::new(false));
        let res = run_scan_engine(
            &client_kp.privkey,
            &[srv],
            &settings,
            &[],
            cancel,
            pause,
            |_| {},
            |_| {},
        )
        .await;

        let _ = srv_task.await;
        let _ = spoof_task.await;

        assert_eq!(res.rows.len(), 2, "Both authentic and spoofed replies should be classified");
        assert_eq!(res.rows[0].port, good_port, "Authentic Noise_IKpsk2 port must rank #1");
        assert_eq!(res.rows[0].crypto_status, "VERIFIED");
        assert!(res.rows[0].tested, "Authentic port should pass Phase-2 stability probes");
        assert_eq!(res.rows[1].port, spoof_port, "Fake DPI port must rank below authentic");
        assert_eq!(res.rows[1].crypto_status, "SPOOFED");
        assert!(!res.rows[1].tested, "Spoofed port must be skipped in Phase-2 stability");
        assert_eq!(res.forensics.verified, 1);
        assert_eq!(res.forensics.spoofed, 1);
    }
}
