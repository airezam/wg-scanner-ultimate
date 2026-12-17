use base64::{engine::general_purpose::{STANDARD as B64, URL_SAFE_NO_PAD as B64_URL}, Engine as _};
use flate2::{write::ZlibEncoder, Compression};
use ipnet::Ipv4Net;
use percent_encoding::{utf8_percent_encode, NON_ALPHANUMERIC};
use qrcode::QrCode;
use rand::Rng;
use similar::{ChangeTag, TextDiff};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::Write;
use std::net::UdpSocket as StdUdpSocket;
use std::path::Path;
use std::sync::Mutex;
use std::time::Duration;
use zip::write::SimpleFileOptions;

use crate::constants::{
    dns_preset_value, AppSettings, APP_NAME, APP_VERSION, CLOUDFLARE_WARP_PUBKEY,
    CREATOR_INSTAGRAM_HANDLE, CREATOR_NAME, CREATOR_TAGLINE, CREATOR_URL, IRAN_BYPASS_CIDRS,
    LAN_BYPASS_CIDRS,
};
use crate::importer::WgServer;
use crate::scanner::{ScanResult, ScanRow};
use crate::storage::{safe_filename, HistoryEntry, HistoryPortStat, HistoryTopEntry};
use crate::tunnel::{run_hidden_cmd, subtract_ipv4_nets};

fn format_endpoint(ip: &str, port: u16) -> String {
    if ip.contains(':') {
        format!("[{ip}]:{port}")
    } else {
        format!("{ip}:{port}")
    }
}

pub fn resolve_dns_setting(s: &AppSettings) -> String {
    if s.dns_profile == "Custom" {
        s.custom_dns.trim().to_string()
    } else {
        dns_preset_value(&s.dns_profile).unwrap_or("1.1.1.1, 1.0.0.1").to_string()
    }
}

pub fn resolve_mtu_setting(s: &AppSettings) -> Option<u16> {
    let m = s.mtu_value.trim();
    if m.eq_ignore_ascii_case("auto") || m.is_empty() {
        None
    } else {
        m.parse::<u16>().ok().map(|v| v.clamp(1200, 1480))
    }
}

pub fn compute_allowed_ips(lan_bypass: bool, iran_bypass: bool, custom_excludes: &str) -> String {
    if !lan_bypass && !iran_bypass && custom_excludes.trim().is_empty() {
        return "0.0.0.0/0, ::/0".into();
    }
    let mut excludes: Vec<Ipv4Net> = Vec::new();
    if lan_bypass {
        for c in LAN_BYPASS_CIDRS {
            if let Ok(n) = c.parse::<Ipv4Net>() {
                excludes.push(n);
            }
        }
    }
    if iran_bypass {
        for c in IRAN_BYPASS_CIDRS {
            if let Ok(n) = c.parse::<Ipv4Net>() {
                excludes.push(n);
            }
        }
    }
    for tok in custom_excludes.split(|c: char| c.is_whitespace() || c == ',' || c == ';') {
        let t = tok.trim();
        if t.is_empty() {
            continue;
        }
        let parsed = if t.contains('/') {
            t.parse::<Ipv4Net>().ok()
        } else {
            format!("{t}/32").parse::<Ipv4Net>().ok()
        };
        if let Some(n) = parsed {
            excludes.push(n);
        }
    }
    let nets = subtract_ipv4_nets(vec!["0.0.0.0/0".parse().unwrap()], &excludes);
    let list: Vec<String> = nets.into_iter().map(|n| n.to_string()).collect();
    if list.is_empty() {
        "0.0.0.0/0".into()
    } else {
        list.join(", ")
    }
}

pub fn build_wireguard_conf(
    template_conf: Option<&str>,
    default_priv: &str,
    row: &ScanRow,
    settings: &AppSettings,
    compact_for_qr: bool,
) -> String {
    let srv = &row.server;
    let privkey = srv.privkey.as_deref().unwrap_or(default_priv);
    let address = srv
        .address
        .as_deref()
        .filter(|s| !s.is_empty())
        .or_else(|| {
            template_conf.and_then(|t| {
                t.lines()
                    .find(|l| l.trim().to_ascii_lowercase().starts_with("address"))
                    .and_then(|l| l.split_once('='))
                    .map(|(_, v)| v.trim())
            })
        })
        .unwrap_or("10.64.0.1/32");
    let dns = resolve_dns_setting(settings);
    let mtu = resolve_mtu_setting(settings).unwrap_or(1280);
    let allowed = if compact_for_qr {
        "0.0.0.0/0, ::/0".into()
    } else {
        compute_allowed_ips(settings.lan_bypass, settings.iran_bypass, &settings.split_excludes)
    };
    let ep = format_endpoint(&srv.ip, row.port);

    let mut lines = Vec::new();
    if !compact_for_qr {
        lines.push(format!("# {APP_NAME} v{APP_VERSION} — {} ({:.0}ms, Grade {})", row.name, row.ping_ms, row.rank_grade));
        lines.push(format!("# {CREATOR_TAGLINE} ({CREATOR_URL}) | {CREATOR_NAME} | IG {CREATOR_INSTAGRAM_HANDLE}"));
    }
    lines.push("[Interface]".into());
    lines.push(format!("PrivateKey = {privkey}"));
    lines.push(format!("Address = {address}"));
    if !dns.is_empty() {
        lines.push(format!("DNS = {dns}"));
    }
    lines.push(format!("MTU = {mtu}"));

    if settings.awg_enabled {
        let p = &settings.awg_params;
        for (k, v) in [
            ("Jc", &p.jc), ("Jmin", &p.jmin), ("Jmax", &p.jmax),
            ("S1", &p.s1), ("S2", &p.s2),
            ("H1", &p.h1), ("H2", &p.h2), ("H3", &p.h3), ("H4", &p.h4),
            ("I1", &p.i1),
        ] {
            if !v.trim().is_empty() {
                lines.push(format!("{k} = {}", v.trim()));
            }
        }
    }

    lines.push(String::new());
    lines.push("[Peer]".into());
    lines.push(format!("PublicKey = {}", srv.pubkey));
    if let Some(ref psk) = srv.psk {
        if !psk.trim().is_empty() {
            lines.push(format!("PresharedKey = {}", psk.trim()));
        }
    }
    lines.push(format!("Endpoint = {ep}"));
    lines.push(format!("AllowedIPs = {allowed}"));
    lines.push("PersistentKeepalive = 25".into());
    lines.join("\n") + "\n"
}

pub fn build_wireguard_uri(default_priv: &str, row: &ScanRow, settings: &AppSettings) -> String {
    let srv = &row.server;
    let privkey = srv.privkey.as_deref().unwrap_or(default_priv);
    let addr = srv.address.as_deref().unwrap_or("10.64.0.1/32");
    let mtu = resolve_mtu_setting(settings).unwrap_or(1280);
    let enc = |s: &str| utf8_percent_encode(s, NON_ALPHANUMERIC).to_string();
    let ep = format_endpoint(&srv.ip, row.port);
    let mut q = vec![
        format!("publickey={}", enc(&srv.pubkey)),
        format!("address={}", enc(addr)),
        format!("mtu={mtu}"),
    ];
    if let Some(ref psk) = srv.psk {
        if !psk.is_empty() {
            q.push(format!("presharedkey={}", enc(psk)));
        }
    }
    let frag = enc(&format!("{} ({:.0}ms)", row.name, row.ping_ms));
    format!("wireguard://{}@{ep}?{}#{frag}", enc(privkey), q.join("&"))
}

pub fn select_diverse_failover(rows: &[ScanRow], count: usize) -> Vec<ScanRow> {
    let clean: Vec<ScanRow> = rows
        .iter()
        .filter(|r| !r.blacklisted && r.crypto_status != "SPOOFED")
        .cloned()
        .collect();
    if clean.len() <= count {
        return clean;
    }
    let s16 = |ip: &str| -> String {
        let p: Vec<&str> = ip.split('.').collect();
        if p.len() == 4 { format!("{}.{}", p[0], p[1]) } else { ip.chars().take(16).collect() }
    };
    let mut picked = Vec::new();
    let mut used_c = HashSet::new();
    let mut used_p = HashSet::new();
    let mut used_s = HashSet::new();
    let mut used_id = HashSet::new();

    for r in &clean {
        if picked.len() >= count { break; }
        let s = s16(&r.ip);
        if !used_c.contains(&r.country) && !used_s.contains(&s) {
            used_c.insert(r.country.clone());
            used_p.insert(r.port);
            used_s.insert(s);
            used_id.insert(r.id.clone());
            picked.push(r.clone());
        }
    }
    for r in &clean {
        if picked.len() >= count { break; }
        if used_id.contains(&r.id) { continue; }
        let s = s16(&r.ip);
        if !used_p.contains(&r.port) || !used_s.contains(&s) {
            used_p.insert(r.port);
            used_s.insert(s);
            used_id.insert(r.id.clone());
            picked.push(r.clone());
        }
    }
    for r in &clean {
        if picked.len() >= count { break; }
        if used_id.insert(r.id.clone()) {
            picked.push(r.clone());
        }
    }
    picked
}

pub fn select_best_per_country(rows: &[ScanRow]) -> Vec<ScanRow> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for r in rows {
        if r.blacklisted || r.crypto_status == "SPOOFED" {
            continue;
        }
        if seen.insert(r.country.clone()) {
            out.push(r.clone());
        }
    }
    out
}

pub fn build_singbox_failover_json(
    default_priv: &str,
    rows: &[ScanRow],
    settings: &AppSettings,
    use_warp_multihop: bool,
) -> String {
    let mtu = resolve_mtu_setting(settings).unwrap_or(1280);
    let mut outbounds = Vec::new();
    let mut tags = Vec::new();

    for (idx, r) in rows.iter().take(10).enumerate() {
        let tag = format!("wg-{:02}-{}-p{}", idx + 1, safe_filename(&r.name).chars().take(18).collect::<String>(), r.port);
        tags.push(tag.clone());
        let addr_v: Vec<String> = r
            .server
            .address
            .as_deref()
            .unwrap_or("10.64.0.1/32")
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        let mut ob = serde_json::json!({
            "type": "wireguard",
            "tag": tag,
            "server": r.ip,
            "server_port": r.port,
            "local_address": addr_v,
            "private_key": r.server.privkey.as_deref().unwrap_or(default_priv),
            "peer_public_key": r.server.pubkey,
            "mtu": mtu,
        });
        if let Some(ref psk) = r.server.psk {
            if !psk.is_empty() {
                ob["pre_shared_key"] = serde_json::json!(psk);
            }
        }
        outbounds.push(ob);
    }

    let has_warp = use_warp_multihop && !settings.warp_privkey.trim().is_empty();
    let mut selector_list = vec!["auto-wg-failover".to_string()];
    if has_warp {
        selector_list.insert(0, "warp-clean-exit".into());
        let res_v: Vec<u8> = settings
            .warp_reserved
            .split(',')
            .filter_map(|s| s.trim().parse::<u8>().ok())
            .collect();
        let mut wob = serde_json::json!({
            "type": "wireguard",
            "tag": "warp-clean-exit",
            "server": "162.159.192.1",
            "server_port": 2408,
            "local_address": [settings.warp_address.clone()],
            "private_key": settings.warp_privkey.clone(),
            "peer_public_key": CLOUDFLARE_WARP_PUBKEY,
            "mtu": mtu.min(1280),
            "detour": "auto-wg-failover",
        });
        if res_v.len() == 3 {
            wob["reserved"] = serde_json::json!(res_v);
        }
        outbounds.push(wob);
    }
    selector_list.extend(tags.clone());

    let mut final_outbounds = vec![
        serde_json::json!({"type": "selector", "tag": "proxy", "outbounds": selector_list, "default": if has_warp { "warp-clean-exit" } else { "auto-wg-failover" }}),
        serde_json::json!({"type": "urltest", "tag": "auto-wg-failover", "outbounds": tags, "url": "https://www.gstatic.com/generate_204", "interval": "3m", "tolerance": 50}),
    ];
    final_outbounds.extend(outbounds);
    final_outbounds.push(serde_json::json!({"type": "direct", "tag": "direct"}));

    let mut rules = vec![serde_json::json!({"ip_is_private": true, "outbound": "direct"})];
    if settings.iran_bypass {
        rules.push(serde_json::json!({"ip_cidr": IRAN_BYPASS_CIDRS, "outbound": "direct"}));
    }

    let cfg = serde_json::json!({
        "_meta": format!("{APP_NAME} v{APP_VERSION} | {CREATOR_TAGLINE} ({CREATOR_URL})"),
        "log": {"level": "info"},
        "inbounds": [{"type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": 2080}],
        "outbounds": final_outbounds,
        "route": {"rules": rules, "final": "proxy", "auto_detect_interface": true},
    });
    serde_json::to_string_pretty(&cfg).unwrap_or_default()
}

pub fn build_clash_mihomo_yaml(
    default_priv: &str,
    rows: &[ScanRow],
    settings: &AppSettings,
    use_warp_multihop: bool,
) -> String {
    let mtu = resolve_mtu_setting(settings).unwrap_or(1280);
    let dns_ip = resolve_dns_setting(settings)
        .split(',')
        .next()
        .unwrap_or("1.1.1.1")
        .trim()
        .to_string();
    let mut lines = vec![
        format!("# {APP_NAME} v{APP_VERSION} — Clash Meta / Mihomo Failover"),
        format!("# {CREATOR_TAGLINE} | {CREATOR_URL}"),
        "mixed-port: 7890".into(),
        "allow-lan: false".into(),
        "mode: rule".into(),
        "dns:".into(),
        "  enable: true".into(),
        "  enhanced-mode: fake-ip".into(),
        "  nameserver:".into(),
        format!("    - {dns_ip}"),
        "    - 1.0.0.1".into(),
        String::new(),
        "proxies:".into(),
    ];

    let mut names = Vec::new();
    for (idx, r) in rows.iter().take(10).enumerate() {
        let pname = format!("WG-{:02}-{}-p{}", idx + 1, safe_filename(&r.name).chars().take(20).collect::<String>(), r.port);
        names.push(pname.clone());
        let ip4 = r
            .server
            .address
            .as_deref()
            .unwrap_or("10.64.0.1/32")
            .split(',')
            .next()
            .unwrap_or("10.64.0.1")
            .split('/')
            .next()
            .unwrap_or("10.64.0.1")
            .trim();
        lines.extend([
            format!("  - name: \"{pname}\""),
            "    type: wireguard".into(),
            format!("    server: \"{}\"", r.ip),
            format!("    port: {}", r.port),
            format!("    ip: \"{ip4}\""),
            format!("    private-key: \"{}\"", r.server.privkey.as_deref().unwrap_or(default_priv)),
            format!("    public-key: \"{}\"", r.server.pubkey),
            format!("    mtu: {mtu}"),
            "    udp: true".into(),
            "    remote-dns-resolve: true".into(),
        ]);
        if let Some(ref psk) = r.server.psk {
            if !psk.is_empty() {
                lines.push(format!("    pre-shared-key: \"{psk}\""));
            }
        }
    }

    let has_warp = use_warp_multihop && !settings.warp_privkey.trim().is_empty();
    if has_warp {
        let wa = settings.warp_address.split('/').next().unwrap_or("172.16.0.2");
        let res_v: Vec<u8> = settings
            .warp_reserved
            .split(',')
            .filter_map(|s| s.trim().parse::<u8>().ok())
            .collect();
        lines.extend([
            "  - name: \"WARP-Clean-Exit\"".into(),
            "    type: wireguard".into(),
            "    server: \"162.159.192.1\"".into(),
            "    port: 2408".into(),
            format!("    ip: \"{wa}\""),
            format!("    private-key: \"{}\"", settings.warp_privkey),
            format!("    public-key: \"{CLOUDFLARE_WARP_PUBKEY}\""),
            format!("    mtu: {}", mtu.min(1280)),
            "    udp: true".into(),
            "    dialer-proxy: \"AUTO-FASTEST\"".into(),
        ]);
        if res_v.len() == 3 {
            lines.push(format!("    reserved: [{}, {}, {}]", res_v[0], res_v[1], res_v[2]));
        }
    }

    lines.push(String::new());
    lines.push("proxy-groups:".into());
    lines.push("  - name: \"PROXY\"".into());
    lines.push("    type: select".into());
    lines.push("    proxies:".into());
    if has_warp {
        lines.push("      - \"WARP-Clean-Exit\"".into());
    }
    lines.push("      - \"AUTO-FASTEST\"".into());
    for n in &names {
        lines.push(format!("      - \"{n}\""));
    }
    lines.push("  - name: \"AUTO-FASTEST\"".into());
    lines.push("    type: url-test".into());
    lines.push("    url: http://www.gstatic.com/generate_204".into());
    lines.push("    interval: 180".into());
    lines.push("    proxies:".into());
    for n in &names {
        lines.push(format!("      - \"{n}\""));
    }
    lines.push(String::new());
    lines.push("rules:".into());
    lines.push("  - IP-CIDR,192.168.0.0/16,DIRECT,no-resolve".into());
    lines.push("  - IP-CIDR,10.0.0.0/8,DIRECT,no-resolve".into());
    if settings.iran_bypass {
        lines.push("  - DOMAIN-SUFFIX,ir,DIRECT".into());
    }
    lines.push("  - MATCH,PROXY".into());
    lines.join("\n") + "\n"
}

pub fn build_xray_wg_json(default_priv: &str, row: &ScanRow, settings: &AppSettings) -> String {
    let mtu = resolve_mtu_setting(settings).unwrap_or(1280);
    let addrs: Vec<String> = row
        .server
        .address
        .as_deref()
        .unwrap_or("10.64.0.1/32")
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    let mut peer = serde_json::json!({
        "publicKey": row.server.pubkey,
        "endpoint": format_endpoint(&row.ip, row.port),
        "allowedIPs": ["0.0.0.0/0", "::/0"],
        "keepAlive": 25,
    });
    if let Some(ref psk) = row.server.psk {
        if !psk.is_empty() {
            peer["preSharedKey"] = serde_json::json!(psk);
        }
    }
    let out = serde_json::json!({
        "_comment": format!("{APP_NAME} v{APP_VERSION} Xray Outbound | {CREATOR_TAGLINE} ({CREATOR_URL})"),
        "tag": format!("wg-{}", safe_filename(&row.name).chars().take(20).collect::<String>()),
        "protocol": "wireguard",
        "settings": {
            "secretKey": row.server.privkey.as_deref().unwrap_or(default_priv),
            "address": addrs,
            "peers": [peer],
            "mtu": mtu,
            "kernelMode": false,
        }
    });
    serde_json::to_string_pretty(&out).unwrap_or_default()
}

/// Mobile Client Exporter (#7): Official AmneziaVPN `vpn://` URI (Qt qCompress 4B BE len + zlib JSON + URL-safe base64).
pub fn build_amnezia_vpn_uri(
    template_conf: Option<&str>,
    default_priv: &str,
    row: &ScanRow,
    settings: &AppSettings,
) -> Result<String, String> {
    let conf_text = build_wireguard_conf(template_conf, default_priv, row, settings, true);
    let dns_full = resolve_dns_setting(settings);
    let mut dns_parts = dns_full.split(',').map(|s| s.trim()).filter(|s| !s.is_empty());
    let dns1 = dns_parts.next().unwrap_or("1.1.1.1");
    let dns2 = dns_parts.next().unwrap_or("1.0.0.1");

    let container_key = if settings.awg_enabled { "awg" } else { "wireguard" };
    let container_name = if settings.awg_enabled { "amnezia-awg" } else { "amnezia-wireguard" };
    let last_cfg = serde_json::json!({
        "config": conf_text,
        "hostName": row.ip,
        "port": row.port,
        "mtu": resolve_mtu_setting(settings).unwrap_or(1280).to_string(),
        "client_priv_key": row.server.privkey.as_deref().unwrap_or(default_priv),
        "server_pub_key": row.server.pubkey,
    });
    let mut container_obj = serde_json::Map::new();
    container_obj.insert("container".into(), serde_json::json!(container_name));
    container_obj.insert(
        container_key.into(),
        serde_json::json!({
            "last_config": last_cfg.to_string(),
            "port": row.port.to_string(),
            "transport_proto": "udp"
        }),
    );

    let root = serde_json::json!({
        "containers": [serde_json::Value::Object(container_obj)],
        "defaultContainer": container_name,
        "description": format!("{} ({:.0}ms)", row.name, row.ping_ms),
        "dns1": dns1,
        "dns2": dns2,
        "hostName": row.ip
    });
    let raw = serde_json::to_vec(&root).map_err(|e| e.to_string())?;
    let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
    enc.write_all(&raw).map_err(|e| e.to_string())?;
    let compressed = enc.finish().map_err(|e| e.to_string())?;

    let mut qcomp = Vec::with_capacity(4 + compressed.len());
    qcomp.extend_from_slice(&(raw.len() as u32).to_be_bytes());
    qcomp.extend_from_slice(&compressed);
    Ok(format!("vpn://{}", B64_URL.encode(qcomp)))
}

/// Mobile Client Exporter (#7): Hiddify Next JSON profile (Sing-box + AmneziaWG extensions).
pub fn build_hiddify_profile_json(
    default_priv: &str,
    rows: &[ScanRow],
    settings: &AppSettings,
) -> String {
    let mtu = resolve_mtu_setting(settings).unwrap_or(1280);
    let mut outbounds = Vec::new();
    let mut tags = Vec::new();
    for (idx, r) in rows.iter().take(10).enumerate() {
        let tag = format!("{} ({:.0}ms wg:{})", safe_filename(&r.name).chars().take(18).collect::<String>(), r.ping_ms, r.port);
        tags.push(tag.clone());
        let addr_v: Vec<String> = r
            .server
            .address
            .as_deref()
            .unwrap_or("10.64.0.1/32")
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        let mut ob = serde_json::json!({
            "type": "wireguard",
            "tag": tag,
            "server": r.ip,
            "server_port": r.port,
            "local_address": addr_v,
            "private_key": r.server.privkey.as_deref().unwrap_or(default_priv),
            "peer_public_key": r.server.pubkey,
            "mtu": mtu,
        });
        if let Some(ref psk) = r.server.psk {
            if !psk.is_empty() {
                ob["pre_shared_key"] = serde_json::json!(psk);
            }
        }
        if settings.awg_enabled {
            let p = &settings.awg_params;
            ob["fake_packets"] = serde_json::json!(format!("{}-{}", p.jc, p.jmax));
            ob["amnezia"] = serde_json::json!({
                "jc": p.jc.parse::<u32>().unwrap_or(4),
                "jmin": p.jmin.parse::<u32>().unwrap_or(40),
                "jmax": p.jmax.parse::<u32>().unwrap_or(70),
                "s1": p.s1.parse::<u32>().unwrap_or(0),
                "s2": p.s2.parse::<u32>().unwrap_or(0),
                "h1": p.h1.parse::<u32>().unwrap_or(1),
                "h2": p.h2.parse::<u32>().unwrap_or(2),
                "h3": p.h3.parse::<u32>().unwrap_or(3),
                "h4": p.h4.parse::<u32>().unwrap_or(4),
            });
        }
        let _ = idx;
        outbounds.push(ob);
    }
    let mut final_obs = vec![
        serde_json::json!({"type": "selector", "tag": "select", "outbounds": std::iter::once("auto".to_string()).chain(tags.clone()).collect::<Vec<_>>()}),
        serde_json::json!({"type": "urltest", "tag": "auto", "outbounds": tags, "url": "https://www.gstatic.com/generate_204", "interval": "3m"}),
    ];
    final_obs.extend(outbounds);
    final_obs.push(serde_json::json!({"type": "direct", "tag": "direct"}));
    let cfg = serde_json::json!({
        "_meta": format!("{APP_NAME} v{APP_VERSION} Hiddify Next Profile | {CREATOR_TAGLINE}"),
        "outbounds": final_obs,
        "route": {
            "rules": if settings.iran_bypass {
                vec![
                    serde_json::json!({"ip_is_private": true, "outbound": "direct"}),
                    serde_json::json!({"ip_cidr": IRAN_BYPASS_CIDRS, "outbound": "direct"}),
                ]
            } else {
                vec![serde_json::json!({"ip_is_private": true, "outbound": "direct"})]
            },
            "final": "select"
        }
    });
    serde_json::to_string_pretty(&cfg).unwrap_or_default()
}

/// Mobile Client Exporter (#7): NekoBox / v2rayNG multi-URI subscription list.
pub fn build_nekobox_v2rayng_links(
    default_priv: &str,
    rows: &[ScanRow],
    settings: &AppSettings,
) -> String {
    let mut lines = vec![
        format!("# {APP_NAME} v{APP_VERSION} — NekoBox / v2rayNG WireGuard Links ({CREATOR_TAGLINE})"),
    ];
    for r in rows.iter().take(15) {
        lines.push(build_wireguard_uri(default_priv, r, settings));
    }
    lines.join("\n") + "\n"
}

pub fn build_warp_in_warp_singbox(entry_ip: &str, entry_port: u16, settings: &AppSettings, fallback_priv: &str) -> String {
    let privk = if settings.warp_privkey.trim().is_empty() {
        fallback_priv
    } else {
        settings.warp_privkey.trim()
    };
    let res_v: Vec<u8> = settings
        .warp_reserved
        .split(',')
        .filter_map(|s| s.trim().parse::<u8>().ok())
        .collect();
    let mut hop1 = serde_json::json!({
        "type": "wireguard", "tag": "warp-entry-hop1",
        "server": entry_ip, "server_port": entry_port,
        "local_address": [settings.warp_address.clone()],
        "private_key": privk, "peer_public_key": CLOUDFLARE_WARP_PUBKEY, "mtu": 1280
    });
    let mut hop2 = serde_json::json!({
        "type": "wireguard", "tag": "warp-exit-hop2",
        "server": "162.159.193.1", "server_port": 2408,
        "local_address": [settings.warp_address.clone()],
        "private_key": privk, "peer_public_key": CLOUDFLARE_WARP_PUBKEY,
        "mtu": 1240, "detour": "warp-entry-hop1"
    });
    if res_v.len() == 3 {
        hop1["reserved"] = serde_json::json!(res_v);
        hop2["reserved"] = serde_json::json!(res_v);
    }
    let mut rules = vec![serde_json::json!({"ip_is_private": true, "outbound": "direct"})];
    if settings.iran_bypass {
        rules.push(serde_json::json!({"ip_cidr": IRAN_BYPASS_CIDRS, "outbound": "direct"}));
    }
    let cfg = serde_json::json!({
        "_meta": format!("{APP_NAME} v{APP_VERSION} WARP-in-WARP | {CREATOR_TAGLINE} ({CREATOR_URL})"),
        "log": {"level": "info"},
        "inbounds": [{"type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": 2080}],
        "outbounds": [
            {"type": "selector", "tag": "proxy", "outbounds": ["warp-exit-hop2", "warp-entry-hop1"], "default": "warp-exit-hop2"},
            hop2, hop1, {"type": "direct", "tag": "direct"}
        ],
        "route": {"rules": rules, "final": "proxy", "auto_detect_interface": true},
    });
    serde_json::to_string_pretty(&cfg).unwrap_or_default()
}

pub fn generate_router_scripts(row: &ScanRow, settings: &AppSettings) -> String {
    let iface = if settings.router_iface.trim().is_empty() { "wireguard1" } else { settings.router_iface.trim() };
    let comment = if settings.router_peer_comment.trim().is_empty() { "wg-scanner" } else { settings.router_peer_comment.trim() };
    format!(
        "# === MikroTik RouterOS v7 ({APP_NAME} v{APP_VERSION} | {CREATOR_TAGLINE}) ===\n\
         /interface wireguard peers set [find comment=\"{comment}\"] endpoint-address={} endpoint-port={} public-key=\"{}\" persistent-keepalive=25s\n\n\
         # === OpenWrt UCI ===\n\
         uci set network.{iface}_peer.endpoint_host='{}'\n\
         uci set network.{iface}_peer.endpoint_port='{}'\n\
         uci set network.{iface}_peer.public_key='{}'\n\
         uci commit network && /etc/init.d/network reload\n",
        row.ip, row.port, row.server.pubkey, row.ip, row.port, row.server.pubkey
    )
}

pub fn generate_mikrotik_failover_script(rows: &[ScanRow], settings: &AppSettings) -> String {
    let comment = if settings.router_peer_comment.trim().is_empty() { "wg-scanner" } else { settings.router_peer_comment.trim() };
    let pool: Vec<String> = rows
        .iter()
        .take(6)
        .map(|r| format!("{{ip=\"{}\"; port={}; pub=\"{}\"}}", r.ip, r.port, r.server.pubkey))
        .collect();
    format!(
        "# {APP_NAME} v{APP_VERSION} — MikroTik Netwatch Auto-Failover ({CREATOR_TAGLINE})\n\
         /system script add name=\"wg-autofailover\" source={{\n\
         :global wgIdx;\n\
         :if ([:typeof $wgIdx] = \"nothing\") do={{ :set wgIdx 0 }}\n\
         :local pool ({{ {} }});\n\
         :set wgIdx (($wgIdx + 1) % [:len $pool]);\n\
         :local target ($pool->$wgIdx);\n\
         /interface wireguard peers set [find comment=\"{comment}\"] endpoint-address=($target->\"ip\") endpoint-port=($target->\"port\") public-key=($target->\"pub\");\n\
         :log warning (\"WG Auto-Failover switched -> \" . ($target->\"ip\") . \":\" . ($target->\"port\"));\n\
         }}\n\
         /tool netwatch add host=1.1.1.1 interval=30s timeout=2s down-script=\"/system script run wg-autofailover\"\n",
        pool.join("; ")
    )
}

#[derive(Clone)]
struct MikrotikRollbackSnap {
    base_url: String,
    auth: String,
    pid: String,
    comment: String,
    prev_payload: serde_json::Value,
}

static LAST_MIKROTIK_ROLLBACK: Mutex<Option<MikrotikRollbackSnap>> = Mutex::new(None);

pub async fn push_to_mikrotik_router(row: &ScanRow, settings: &AppSettings) -> Result<String, String> {
    let host = settings.router_host.trim();
    if host.is_empty() {
        return Err("Router IP/Host is empty.".into());
    }
    let port = settings.router_port.trim();
    let user = settings.router_user.trim();
    let pass = &settings.router_pass;
    let iface = settings.router_iface.trim();
    let comment = settings.router_peer_comment.trim();

    if settings.router_method.contains("SSH") {
        let ssh_port = if port.chars().all(|c| c.is_ascii_digit()) && !port.is_empty() { port.to_string() } else { "22".to_string() };
        let remote = format!(
            "/interface wireguard peers set [find comment=\"{comment}\"] endpoint-address={} endpoint-port={} public-key=\"{}\" persistent-keepalive=25s",
            row.ip, row.port, row.server.pubkey
        );
        let target = format!("{user}@{host}");
        let (rc, out, err) = tokio::task::spawn_blocking(move || {
            run_hidden_cmd(
                "ssh",
                &["-o", "StrictHostKeyChecking=accept-new", "-o", "ConnectTimeout=6", "-p", &ssh_port, &target, &remote],
            )
        })
        .await
        .map_err(|e| e.to_string())?;
        return if rc == 0 {
            Ok(format!("Updated MikroTik peer '{comment}' via SSH -> {}:{}", row.ip, row.port))
        } else {
            Err(format!("SSH failed: {}", if err.is_empty() { out } else { err }))
        };
    }

    let scheme = if settings.router_method.contains("HTTP)") && !settings.router_method.contains("HTTPS") { "http" } else { "https" };
    let base_url = format!("{scheme}://{host}:{port}/rest");
    let auth = format!("Basic {}", B64.encode(format!("{user}:{pass}")));
    let client = reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .timeout(Duration::from_secs(7))
        .build()
        .map_err(|e| e.to_string())?;

    let list_resp = client
        .get(format!("{base_url}/interface/wireguard/peers"))
        .header("Authorization", &auth)
        .send()
        .await
        .map_err(|e| format!("MikroTik REST error: {e}"))?;
    if !list_resp.status().is_success() {
        let st = list_resp.status();
        let body = list_resp.text().await.unwrap_or_default();
        return Err(format!("MikroTik REST HTTP {st}: {body}"));
    }
    let peers: Vec<serde_json::Value> = list_resp
        .json()
        .await
        .map_err(|e| format!("Invalid MikroTik JSON: {e}"))?;

    let target = peers
        .iter()
        .find(|p| p["comment"].as_str() == Some(comment))
        .or_else(|| peers.iter().find(|p| p["interface"].as_str() == Some(iface)));

    let payload = serde_json::json!({
        "endpoint-address": row.ip,
        "endpoint-port": row.port.to_string(),
        "public-key": row.server.pubkey,
        "persistent-keepalive": "25s",
    });

    if let Some(t) = target {
        if let Some(pid) = t[".id"].as_str() {
            *LAST_MIKROTIK_ROLLBACK.lock().unwrap_or_else(|e| e.into_inner()) = Some(MikrotikRollbackSnap {
                base_url: base_url.clone(),
                auth: auth.clone(),
                pid: pid.to_string(),
                comment: comment.to_string(),
                prev_payload: serde_json::json!({
                    "endpoint-address": t["endpoint-address"].as_str().unwrap_or(""),
                    "endpoint-port": t["endpoint-port"].as_str().unwrap_or("51820"),
                    "public-key": t["public-key"].as_str().unwrap_or(""),
                    "persistent-keepalive": t["persistent-keepalive"].as_str().unwrap_or("25s"),
                }),
            });
            let patch_resp = client
                .patch(format!("{base_url}/interface/wireguard/peers/{pid}"))
                .header("Authorization", &auth)
                .json(&payload)
                .send()
                .await
                .map_err(|e| format!("MikroTik PATCH error: {e}"))?;
            if !patch_resp.status().is_success() {
                let st = patch_resp.status();
                let body = patch_resp.text().await.unwrap_or_default();
                return Err(format!("MikroTik PATCH HTTP {st}: {body}"));
            }
            return Ok(format!("RouterOS peer '{comment}' updated -> {}:{} (Rollback snapshot saved!)", row.ip, row.port));
        }
    }

    let add_payload = serde_json::json!({
        "interface": iface, "comment": comment,
        "endpoint-address": row.ip, "endpoint-port": row.port.to_string(),
        "public-key": row.server.pubkey, "allowed-address": "0.0.0.0/0", "persistent-keepalive": "25s",
    });
    let put_resp = client
        .put(format!("{base_url}/interface/wireguard/peers"))
        .header("Authorization", &auth)
        .json(&add_payload)
        .send()
        .await
        .map_err(|e| format!("MikroTik PUT error: {e}"))?;
    if !put_resp.status().is_success() {
        let st = put_resp.status();
        let body = put_resp.text().await.unwrap_or_default();
        return Err(format!("MikroTik PUT HTTP {st}: {body}"));
    }
    Ok(format!("Created new RouterOS peer '{comment}' on {iface} -> {}:{}", row.ip, row.port))
}

pub async fn rollback_mikrotik_router() -> Result<String, String> {
    let snap = LAST_MIKROTIK_ROLLBACK
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
        .ok_or_else(|| "No previous MikroTik push snapshot available to rollback.".to_string())?;
    let client = reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .timeout(Duration::from_secs(7))
        .build()
        .map_err(|e| e.to_string())?;
    let resp = client
        .patch(format!("{}/interface/wireguard/peers/{}", snap.base_url, snap.pid))
        .header("Authorization", &snap.auth)
        .json(&snap.prev_payload)
        .send()
        .await
        .map_err(|e| format!("Rollback failed: {e}"))?;
    if !resp.status().is_success() {
        let st = resp.status();
        let body = resp.text().await.unwrap_or_default();
        return Err(format!("Rollback HTTP {st}: {body}"));
    }
    Ok(format!(
        "Rolled back MikroTik peer '{}' -> {}:{}",
        snap.comment,
        snap.prev_payload["endpoint-address"].as_str().unwrap_or(""),
        snap.prev_payload["endpoint-port"].as_str().unwrap_or("")
    ))
}

pub fn make_qr_matrix(payload: &str) -> Result<Vec<Vec<bool>>, String> {
    let code = QrCode::new(payload.as_bytes()).map_err(|e| format!("QR error: {e}"))?;
    let w = code.width();
    let mut mat = vec![vec![false; w]; w];
    for y in 0..w {
        for x in 0..w {
            mat[y][x] = code[(x, y)] == qrcode::Color::Dark;
        }
    }
    Ok(mat)
}

pub fn compute_conf_diff(a: &str, b: &str, label_a: &str, label_b: &str) -> String {
    let diff = TextDiff::from_lines(a, b);
    let mut out = vec![format!("--- {label_a}"), format!("+++ {label_b}")];
    let mut changed = false;
    for change in diff.iter_all_changes() {
        let sign = match change.tag() {
            ChangeTag::Delete => { changed = true; "-" }
            ChangeTag::Insert => { changed = true; "+" }
            ChangeTag::Equal => " ",
        };
        out.push(format!("{sign}{}", change.value().trim_end_matches('\n')));
    }
    if changed {
        out.join("\n")
    } else {
        "No differences — both configurations are identical.".into()
    }
}

pub fn country_short_code(country: &str) -> String {
    let low = country.trim().to_ascii_lowercase();
    let code = if low.contains("germany") || low == "de" || low.starts_with("de ") || low.starts_with("de-") {
        "DE"
    } else if low.contains("netherlands") || low == "nl" || low.starts_with("nl ") || low.starts_with("nl-") {
        "NL"
    } else if low.contains("united states") || low.contains("usa") || low == "us" || low.starts_with("us-") {
        "US"
    } else if low.contains("united kingdom") || low == "uk" || low == "gb" || low.starts_with("uk-") {
        "UK"
    } else if low.contains("france") || low == "fr" || low.starts_with("fr-") {
        "FR"
    } else if low.contains("finland") || low == "fi" {
        "FI"
    } else if low.contains("sweden") || low == "se" {
        "SE"
    } else if low.contains("switzerland") || low == "ch" {
        "CH"
    } else if low.contains("austria") || low == "at" {
        "AT"
    } else if low.contains("turkey") || low == "tr" {
        "TR"
    } else if low.contains("canada") || low == "ca" {
        "CA"
    } else if low.contains("singapore") || low == "sg" {
        "SG"
    } else if low.contains("japan") || low == "jp" {
        "JP"
    } else if low.contains("uae") || low.contains("dubai") {
        "AE"
    } else if low.contains("poland") || low == "pl" {
        "PL"
    } else if low.contains("romania") || low == "ro" {
        "RO"
    } else if low.contains("italy") || low == "it" {
        "IT"
    } else if low.contains("spain") || low == "es" {
        "ES"
    } else if low.contains("warp") {
        "WARP"
    } else {
        ""
    };
    if !code.is_empty() {
        code.to_string()
    } else {
        let s: String = safe_filename(country).chars().take(10).collect();
        if s.is_empty() { "WG".into() } else { s }
    }
}

pub fn format_export_conf_name(idx: usize, r: &ScanRow, smart_rename: bool, used: &mut HashSet<String>) -> String {
    let base = if smart_rename {
        let cc = country_short_code(&r.country);
        let grade = r.rank_grade.replace('+', "plus");
        format!("{cc}_{:.0}ms_wg{}_{grade}", r.avg_ms.max(r.ping_ms), r.port)
    } else {
        format!("{:02}_{}_{:.0}ms_p{}_{}", idx + 1, r.rank_grade, r.avg_ms, r.port, safe_filename(&r.name))
    };
    let mut cand = format!("{base}.conf");
    let mut n = 2usize;
    while !used.insert(cand.to_ascii_lowercase()) {
        cand = format!("{base}_{n}.conf");
        n += 1;
    }
    cand
}

pub fn create_configs_zip(
    zip_path: &Path,
    rows: &[ScanRow],
    template_conf: Option<&str>,
    default_priv: &str,
    settings: &AppSettings,
) -> Result<usize, String> {
    let f = fs::File::create(zip_path).map_err(|e| e.to_string())?;
    let mut zw = zip::ZipWriter::new(f);
    let opts = SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);
    let mut used = HashSet::new();
    for (idx, r) in rows.iter().enumerate() {
        let fname = format_export_conf_name(idx, r, settings.smart_rename, &mut used);
        let txt = build_wireguard_conf(template_conf, default_priv, r, settings, false);
        zw.start_file(fname, opts).map_err(|e| e.to_string())?;
        zw.write_all(txt.as_bytes()).map_err(|e| e.to_string())?;
    }
    zw.finish().map_err(|e| e.to_string())?;
    Ok(rows.len())
}

/// Dead Config Cleaner (#3): Exports ONLY verified/cookie alive configs (best port per IP) into a clean ZIP.
pub fn export_clean_alive_zip(
    zip_path: &Path,
    rows: &[ScanRow],
    total_loaded: usize,
    template_conf: Option<&str>,
    default_priv: &str,
    settings: &AppSettings,
) -> Result<(usize, usize), String> {
    let mut seen_ip = HashSet::new();
    let mut alive = Vec::new();
    for r in rows {
        if r.blacklisted || r.crypto_status == "SPOOFED" {
            continue;
        }
        if seen_ip.insert(r.ip.clone()) {
            alive.push(r.clone());
        }
    }
    if alive.is_empty() {
        return Err("No alive verified servers found to export.".into());
    }
    let cnt = create_configs_zip(zip_path, &alive, template_conf, default_priv, settings)?;
    let dead = total_loaded.saturating_sub(cnt);
    Ok((cnt, dead))
}

/// Dead Config Cleaner (#3): Moves dead `.conf` files from a loaded folder into `<folder>/Dead/` ONLY on explicit user confirmation.
pub fn move_dead_configs_in_folder(
    folder_path: &str,
    alive_ips: &HashSet<String>,
) -> Result<(usize, String), String> {
    let p = Path::new(folder_path);
    if !p.is_dir() {
        return Err("Current source is not a folder — select a folder of .conf files first.".into());
    }
    let dead_dir = p.join("Dead");
    let mut moved = 0usize;
    let rd = fs::read_dir(p).map_err(|e| e.to_string())?;
    for entry in rd.flatten() {
        let ep = entry.path();
        if !ep.is_file() {
            continue;
        }
        let ext = ep.extension().and_then(|s| s.to_str()).unwrap_or("");
        if !ext.eq_ignore_ascii_case("conf") {
            continue;
        }
        let Ok(txt) = fs::read_to_string(&ep) else {
            continue;
        };
        let Some(srv) = crate::importer::parse_conf_text(&txt, "") else {
            continue;
        };
        if !alive_ips.contains(&srv.ip) {
            if moved == 0 {
                fs::create_dir_all(&dead_dir).map_err(|e| e.to_string())?;
            }
            if let Some(fname) = ep.file_name() {
                let dest = dead_dir.join(fname);
                if fs::rename(&ep, &dest).is_ok() {
                    moved += 1;
                }
            }
        }
    }
    Ok((moved, dead_dir.to_string_lossy().into_owned()))
}

/// Clean IP Injector (#11): Replaces Endpoint across all loaded configs with a clean IP:Port and packages them into a ready ZIP.
pub fn inject_clean_ip_zip(
    zip_path: &Path,
    servers: &[WgServer],
    default_priv: &str,
    template_conf: Option<&str>,
    clean_ip: &str,
    clean_port: u16,
    settings: &AppSettings,
) -> Result<usize, String> {
    if servers.is_empty() {
        return Err("Load configs first before injecting a Clean IP.".into());
    }
    let parsed_ip: std::net::IpAddr = clean_ip
        .trim()
        .parse()
        .map_err(|_| format!("Invalid Clean IP address: '{clean_ip}'"))?;
    let clean_ip_s = parsed_ip.to_string();

    let f = fs::File::create(zip_path).map_err(|e| e.to_string())?;
    let mut zw = zip::ZipWriter::new(f);
    let opts = SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);
    let mut used = HashSet::new();

    for (idx, srv) in servers.iter().enumerate() {
        let mut s2 = srv.clone();
        s2.ip = clean_ip_s.clone();
        s2.ip_version = if parsed_ip.is_ipv6() { 6 } else { 4 };
        let fake_row = ScanRow {
            id: format!("{clean_ip_s}:{clean_port}"),
            score: 95.0,
            rank_grade: "INJ".into(),
            mos: 4.3,
            gaming_badge: String::new(),
            crypto_status: "VERIFIED".into(),
            trust_pct: 100,
            ping_ms: 0.0,
            avg_ms: 0.0,
            p50_ms: 0.0,
            p95_ms: 0.0,
            p99_ms: 0.0,
            jitter_ms: 0.0,
            loss_pct: 0.0,
            burst_loss: 0,
            tested: false,
            port: clean_port,
            name: s2.name.clone(),
            location: s2.location.clone(),
            country: s2.country.clone(),
            ip: clean_ip_s.clone(),
            favorite: false,
            blacklisted: false,
            awg_used: settings.awg_enabled,
            extra_open_ports: 0,
            server: s2,
        };
        let base = format!(
            "{:02}_{}_clean_p{}",
            idx + 1,
            safe_filename(&srv.name).chars().take(28).collect::<String>(),
            clean_port
        );
        let mut fname = format!("{base}.conf");
        let mut n = 2usize;
        while !used.insert(fname.to_ascii_lowercase()) {
            fname = format!("{base}_{n}.conf");
            n += 1;
        }
        let txt = build_wireguard_conf(template_conf, default_priv, &fake_row, settings, false);
        zw.start_file(fname, opts).map_err(|e| e.to_string())?;
        zw.write_all(txt.as_bytes()).map_err(|e| e.to_string())?;
    }
    zw.finish().map_err(|e| e.to_string())?;
    Ok(servers.len())
}

/// Ready-to-Post Telegram Summary (#5): Clean bilingual formatted summary ready for Telegram channels/groups.
pub fn build_telegram_summary(scan: &ScanResult, isp_name: &str, lang: &str) -> String {
    let is_fa = lang.eq_ignore_ascii_case("FA");
    let mut working_ports: Vec<u16> = scan
        .port_stats
        .iter()
        .filter(|(_, st)| st.replied > 0)
        .map(|(&p, _)| p)
        .collect();
    working_ports.sort_unstable();
    let ports_s = if working_ports.is_empty() {
        "-".to_string()
    } else {
        working_ports.iter().map(|p| p.to_string()).collect::<Vec<_>>().join(", ")
    };

    let mut lines = Vec::new();
    if is_fa {
        lines.push(format!("⚡ گزارش اسکن WireGuard — {APP_NAME} v{APP_VERSION}"));
        lines.push(format!("📡 اپراتور: {isp_name} | ⏱ زمان: {:.1} ثانیه | AWG: {}", scan.elapsed_s, if scan.awg_enabled { "فعال" } else { "خاموش" }));
        lines.push(format!("🔓 پورت‌های باز: {ports_s}"));
        lines.push(format!("🛡 تایید رمزنگاری: ✓ {} واقعی • ⚠ {} شلوغ • ✕ {} فیک DPI", scan.forensics.verified, scan.forensics.cookie, scan.forensics.spoofed));
        lines.push(String::new());
        lines.push("🏆 برترین سرورهای تاییدشده:".into());
    } else {
        lines.push(format!("⚡ WireGuard Scan Report — {APP_NAME} v{APP_VERSION}"));
        lines.push(format!("📡 ISP: {isp_name} | ⏱ Time: {:.1}s | AWG: {}", scan.elapsed_s, if scan.awg_enabled { "ON" } else { "OFF" }));
        lines.push(format!("🔓 Open Ports: {ports_s}"));
        lines.push(format!("🛡 Noise_IKpsk2 Forensics: ✓ {} Verified • ⚠ {} Cookie • ✕ {} Spoofed", scan.forensics.verified, scan.forensics.cookie, scan.forensics.spoofed));
        lines.push(String::new());
        lines.push("🏆 Top Verified Endpoints:".into());
    }

    let medals = ["🥇", "🥈", "🥉", "4️⃣", "5️⃣"];
    let clean_rows: Vec<&ScanRow> = scan
        .rows
        .iter()
        .filter(|r| !r.blacklisted && r.crypto_status != "SPOOFED")
        .take(5)
        .collect();
    if clean_rows.is_empty() {
        lines.push(if is_fa { "❌ هیچ سرور فعالی پیدا نشد." } else { "❌ No verified servers found." }.into());
    } else {
        for (i, r) in clean_rows.iter().enumerate() {
            let m = medals.get(i).copied().unwrap_or("•");
            lines.push(format!(
                "{m} [{}] {} | {:.0}ms (P95 {:.0}ms) | MOS {:.1} | wg:{}",
                r.rank_grade, r.name, r.ping_ms, r.p95_ms.max(r.avg_ms), r.mos, r.port
            ));
        }
    }
    lines.push(String::new());
    lines.push(format!("🚀 {CREATOR_TAGLINE} | GitHub: https://github.com/airezam/wg-scanner-ultimate"));
    lines.join("\n")
}

pub fn create_complete_bundle_zip(
    zip_path: &Path,
    rows: &[ScanRow],
    template_conf: Option<&str>,
    default_priv: &str,
    settings: &AppSettings,
    use_warp_multihop: bool,
) -> Result<usize, String> {
    let pool = if settings.diverse_failover {
        select_diverse_failover(rows, 5)
    } else {
        rows.iter().take(5).cloned().collect()
    };
    let f = fs::File::create(zip_path).map_err(|e| e.to_string())?;
    let mut zw = zip::ZipWriter::new(f);
    let opts = SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);
    let mut used = HashSet::new();
    for (idx, r) in pool.iter().enumerate() {
        let fname = format!("configs/{}", format_export_conf_name(idx, r, settings.smart_rename, &mut used));
        let txt = build_wireguard_conf(template_conf, default_priv, r, settings, false);
        zw.start_file(fname, opts).map_err(|e| e.to_string())?;
        zw.write_all(txt.as_bytes()).map_err(|e| e.to_string())?;
    }
    if !pool.is_empty() {
        zw.start_file("singbox_failover.json", opts).map_err(|e| e.to_string())?;
        zw.write_all(build_singbox_failover_json(default_priv, &pool, settings, use_warp_multihop).as_bytes()).map_err(|e| e.to_string())?;
        zw.start_file("clash_mihomo_failover.yaml", opts).map_err(|e| e.to_string())?;
        zw.write_all(build_clash_mihomo_yaml(default_priv, &pool, settings, use_warp_multihop).as_bytes()).map_err(|e| e.to_string())?;
        zw.start_file("xray_v2rayn_best.json", opts).map_err(|e| e.to_string())?;
        zw.write_all(build_xray_wg_json(default_priv, &pool[0], settings).as_bytes()).map_err(|e| e.to_string())?;
        zw.start_file("mikrotik_netwatch_failover.rsc", opts).map_err(|e| e.to_string())?;
        zw.write_all(generate_mikrotik_failover_script(&pool, settings).as_bytes()).map_err(|e| e.to_string())?;
    }
    zw.finish().map_err(|e| e.to_string())?;
    Ok(pool.len())
}

pub fn export_rows_csv(rows: &[ScanRow], out_path: &Path) -> Result<usize, String> {
    let mut out = String::from("rank_grade,score,mos,crypto_status,trust_pct,ping_ms,avg_ms,p50_ms,p95_ms,p99_ms,jitter_ms,loss_pct,burst_loss,port,name,country,ip\n");
    for r in rows {
        let nm = r.name.replace(',', " ");
        let cn = r.country.replace(',', " ");
        out.push_str(&format!(
            "{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{}\n",
            r.rank_grade, r.score, r.mos, r.crypto_status, r.trust_pct,
            r.ping_ms, r.avg_ms, r.p50_ms, r.p95_ms, r.p99_ms,
            r.jitter_ms, r.loss_pct, r.burst_loss, r.port, nm, cn, r.ip
        ));
    }
    fs::write(out_path, out).map_err(|e| e.to_string())?;
    Ok(rows.len())
}

pub fn make_history_entry(scan: &ScanResult, isp_name: &str, country_filter: &str) -> HistoryEntry {
    let now = chrono::Local::now();
    let hour = now.format("%H").to_string().parse::<u32>().unwrap_or(0);
    let mut ps = HashMap::new();
    for (&port, st) in &scan.port_stats {
        ps.insert(
            port.to_string(),
            HistoryPortStat {
                replied: st.replied,
                total: st.total,
                best_ms: st.best_ms.map(|m| (m * 10.0).round() / 10.0),
                skipped: st.skipped,
            },
        );
    }
    let top5 = scan
        .rows
        .iter()
        .filter(|r| r.crypto_status != "SPOOFED")
        .take(20)
        .map(|r| HistoryTopEntry {
            score: r.score,
            grade: r.rank_grade.clone(),
            ping_ms: r.ping_ms,
            avg_ms: r.avg_ms,
            p95_ms: r.p95_ms,
            jitter_ms: r.jitter_ms,
            loss_pct: r.loss_pct,
            port: r.port,
            name: r.name.clone(),
            country: r.country.clone(),
            ip: r.ip.clone(),
        })
        .collect();
    HistoryEntry {
        timestamp: now.format("%Y-%m-%d %H:%M:%S").to_string(),
        hour,
        isp: isp_name.into(),
        country_filter: country_filter.into(),
        awg_enabled: scan.awg_enabled,
        elapsed_s: scan.elapsed_s,
        answered_combos: scan.answered_combos,
        total_combos: scan.total_combos,
        reachable_locations: scan.reachable_locations,
        port_summary: ps,
        top5,
    }
}

pub fn get_local_lan_ip() -> String {
    if let Ok(sock) = StdUdpSocket::bind("0.0.0.0:0") {
        if sock.connect("8.8.8.8:80").is_ok() {
            if let Ok(local) = sock.local_addr() {
                return local.ip().to_string();
            }
        }
    }
    "127.0.0.1".into()
}

/// Spawns a 60-second tokenized 128-bit HTTP server on LAN to beam a ZIP pack directly to a phone via QR!
pub async fn start_wifi_quick_share(zip_bytes: Vec<u8>, fname: String) -> Result<String, String> {
    let listener = tokio::net::TcpListener::bind("0.0.0.0:0")
        .await
        .map_err(|e| e.to_string())?;
    let port = listener.local_addr().map_err(|e| e.to_string())?.port();
    let mut tok_b = [0u8; 16];
    rand::thread_rng().fill(&mut tok_b);
    let token = hex::encode(tok_b);
    let expected = format!("/dl/{token}/{fname}");
    let lan_ip = get_local_lan_ip();
    let url = format!("http://{lan_ip}:{port}{expected}");

    tokio::spawn(async move {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(60);
        let mut downloads = 0usize;
        while downloads < 2 {
            let now = tokio::time::Instant::now();
            if now >= deadline {
                break;
            }
            match tokio::time::timeout(deadline - now, listener.accept()).await {
                Ok(Ok((mut stream, _))) => {
                    let mut req_buf = [0u8; 1024];
                    if let Ok(Ok(n)) = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut req_buf)).await {
                        let req = String::from_utf8_lossy(&req_buf[..n]);
                        let first_line = req.lines().next().unwrap_or("");
                        let expected_req = format!("GET {expected} ");
                        if first_line.starts_with(&expected_req) {
                            let hdr = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/zip\r\nContent-Disposition: attachment; filename=\"{fname}\"\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                zip_bytes.len()
                            );
                            let _ = stream.write_all(hdr.as_bytes()).await;
                            let _ = stream.write_all(&zip_bytes).await;
                            downloads += 1;
                        } else {
                            let _ = stream.write_all(b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\nInvalid token").await;
                        }
                    }
                }
                _ => break,
            }
        }
    });
    Ok(url)
}
