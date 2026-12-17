use base64::{engine::general_purpose::{STANDARD as B64, URL_SAFE_NO_PAD as B64_URL}, Engine as _};
use flate2::read::ZlibDecoder;
use ipnet::IpNet;
use percent_encoding::percent_decode_str;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs;
use std::io::Read;
use std::net::{IpAddr, ToSocketAddrs};
use std::path::Path;
use std::sync::OnceLock;
use url::Url;

use crate::constants::{SubscriptionEntry, CLOUDFLARE_WARP_PUBKEY};
use crate::crypto::{decode_key32, generate_wg_keypair};
use crate::storage::extract_country_from_name;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WgServer {
    pub name: String,
    pub location: String,
    pub country: String,
    pub ip: String,
    pub ip_version: u8,
    pub pubkey: String,
    #[serde(default)]
    pub privkey: Option<String>,
    #[serde(default)]
    pub psk: Option<String>,
    #[serde(default)]
    pub address: Option<String>,
    #[serde(default)]
    pub default_port: Option<u16>,
    #[serde(default)]
    pub raw_conf: Option<String>,
    #[serde(default)]
    pub has_awg: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoadedInputs {
    pub default_priv: Option<String>,
    pub template_conf: Option<String>,
    pub servers: Vec<WgServer>,
    pub description: String,
}

fn resolve_host_ip(host: &str) -> Option<(String, u8)> {
    let clean = host.trim().trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = clean.parse::<IpAddr>() {
        return Some((ip.to_string(), if ip.is_ipv6() { 6 } else { 4 }));
    }
    if let Ok(mut addrs) = (clean, 51820u16).to_socket_addrs() {
        if let Some(a) = addrs.next() {
            let ip = a.ip();
            return Some((ip.to_string(), if ip.is_ipv6() { 6 } else { 4 }));
        }
    }
    None
}

fn split_endpoint(ep: &str) -> (String, Option<u16>) {
    let s = ep.trim();
    if s.starts_with('[') {
        if let Some(end) = s.find(']') {
            let host = s[1..end].to_string();
            let port = s[end + 1..]
                .strip_prefix(':')
                .and_then(|p| p.trim().parse::<u16>().ok());
            return (host, port);
        }
    }
    if let Some((h, p)) = s.rsplit_once(':') {
        if !h.contains(':') {
            return (h.trim().to_string(), p.trim().parse::<u16>().ok());
        }
    }
    (s.to_string(), None)
}

pub fn parse_conf_text(text: &str, name_hint: &str) -> Option<WgServer> {
    let mut privkey = None;
    let mut pubkey = None;
    let mut psk = None;
    let mut address = None;
    let mut endpoint = None;
    let mut has_awg = false;

    for raw_line in text.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let kl = k.trim().to_ascii_lowercase();
        let val = v.trim().to_string();
        if val.is_empty() {
            continue;
        }
        match kl.as_str() {
            "privatekey" => privkey = Some(val),
            "publickey" => pubkey = Some(val),
            "presharedkey" => psk = Some(val),
            "address" => address = Some(val),
            "endpoint" => endpoint = Some(val),
            "jc" | "jmin" | "jmax" | "s1" | "s2" | "h1" | "h2" | "h3" | "h4" | "i1" => {
                has_awg = true;
            }
            _ => {}
        }
    }

    let pubk = pubkey?;
    let ep = endpoint?;
    let (host, port) = split_endpoint(&ep);
    let (ip, ip_version) = resolve_host_ip(&host)?;
    let name = if name_hint.trim().is_empty() {
        ip.clone()
    } else {
        name_hint.trim().to_string()
    };
    let country = extract_country_from_name(&name);
    Some(WgServer {
        name: name.clone(),
        location: country.clone(),
        country,
        ip,
        ip_version,
        pubkey: pubk,
        privkey,
        psk,
        address,
        default_port: port,
        raw_conf: Some(text.to_string()),
        has_awg,
    })
}

pub fn parse_wireguard_uri(uri: &str) -> Option<WgServer> {
    let parsed = Url::parse(uri.trim()).ok()?;
    if parsed.scheme() != "wireguard" {
        return None;
    }
    let privkey = percent_decode_str(parsed.username())
        .decode_utf8()
        .ok()
        .map(|s| s.to_string())
        .filter(|s| !s.is_empty());
    let host = parsed.host_str()?;
    let port = parsed.port().unwrap_or(51820);
    let (ip, ip_version) = resolve_host_ip(host)?;
    let mut pubkey = None;
    let mut psk = None;
    let mut address = None;
    let mut has_awg = false;
    for (k, v) in parsed.query_pairs() {
        match k.to_ascii_lowercase().as_str() {
            "publickey" => pubkey = Some(v.into_owned()),
            "presharedkey" | "psk" => psk = Some(v.into_owned()),
            "address" => address = Some(v.into_owned()),
            "jc" | "s1" | "h1" | "i1" => has_awg = true,
            _ => {}
        }
    }
    let pubk = pubkey?;
    let name = parsed
        .fragment()
        .and_then(|f| percent_decode_str(f).decode_utf8().ok().map(|s| s.into_owned()))
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("WG-URI-{ip}"));
    let country = extract_country_from_name(&name);
    Some(WgServer {
        name,
        location: country.clone(),
        country,
        ip,
        ip_version,
        pubkey: pubk,
        privkey,
        psk,
        address,
        default_port: Some(port),
        raw_conf: None,
        has_awg,
    })
}

/// Decodes an official AmneziaVPN `vpn://` URI (URL-safe base64 + 4-byte BE Qt qCompress length + zlib JSON).
pub fn parse_amnezia_vpn_uri(uri: &str) -> Option<WgServer> {
    let payload = uri.trim().strip_prefix("vpn://")?;
    let clean: String = payload.chars().filter(|c| !c.is_whitespace()).collect();
    let raw = B64_URL
        .decode(&clean)
        .or_else(|_| B64.decode(&clean))
        .ok()?;
    let zlib_slice = if raw.len() > 6 && (raw[4] == 0x78) {
        &raw[4..]
    } else {
        &raw[..]
    };
    let dec = ZlibDecoder::new(zlib_slice);
    let mut json_str = String::new();
    dec.take(512 * 1024).read_to_string(&mut json_str).ok()?;
    let v: serde_json::Value = serde_json::from_str(&json_str).ok()?;
    let desc = v["description"].as_str().unwrap_or("AmneziaVPN");
    let containers = v["containers"].as_array()?;
    for c in containers {
        for key in ["awg", "wireguard"] {
            if let Some(lc_str) = c[key]["last_config"].as_str() {
                if let Ok(lc_val) = serde_json::from_str::<serde_json::Value>(lc_str) {
                    if let Some(cfg_txt) = lc_val["config"].as_str() {
                        if let Some(mut srv) = parse_conf_text(cfg_txt, desc) {
                            if key == "awg" {
                                srv.has_awg = true;
                            }
                            return Some(srv);
                        }
                    }
                } else if let Some(srv) = parse_conf_text(lc_str, desc) {
                    return Some(srv);
                }
            }
        }
    }
    None
}

/// Decodes WireGuard/AmneziaWG QR codes from a PNG/JPG/WEBP/BMP screenshot image!
pub fn decode_qr_image_bytes(bytes: &[u8]) -> Vec<String> {
    let Ok(img) = image::load_from_memory(bytes) else {
        return Vec::new();
    };
    let luma = img.to_luma8();
    let mut prepared = rqrr::PreparedImage::prepare(luma);
    let grids = prepared.detect_grids();
    let mut out = Vec::new();
    for g in grids {
        if let Ok((_, content)) = g.decode() {
            let trimmed = content.trim().to_string();
            if !trimmed.is_empty() {
                out.push(trimmed);
            }
        }
    }
    out
}

pub fn decode_qr_image_file(path: &Path) -> Vec<String> {
    let Ok(bytes) = fs::read(path) else {
        return Vec::new();
    };
    decode_qr_image_bytes(&bytes)
}

fn dedup_servers(servers: Vec<WgServer>) -> Vec<WgServer> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for s in servers {
        let key = (s.ip.clone(), s.pubkey.clone());
        if seen.insert(key) {
            out.push(s);
        }
    }
    out
}

/// Extracts WireGuard servers from raw `.conf`, `wireguard://`, messy Persian/emoji Telegram posts,
/// base64-encoded bundles, or HTTP(S) subscription URLs!
pub async fn parse_clipboard_or_url(raw_input: &str) -> LoadedInputs {
    let trimmed = raw_input.trim();
    let mut text = trimmed.to_string();

    if (trimmed.starts_with("http://") || trimmed.starts_with("https://")) && !trimmed.contains('\n') {
        if let Ok(client) = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(8))
            .user_agent("WGScannerUltimate/1.0")
            .build()
        {
            if let Ok(resp) = client.get(trimmed).send().await {
                if let Ok(body) = resp.text().await {
                    text = body;
                }
            }
        }
    }

    // Try Base64 decode if it looks like a single base64 blob
    if !text.contains("[Interface]") && !text.contains("wireguard://") && text.len() > 40 {
        let compact: String = text.chars().filter(|c| !c.is_whitespace()).collect();
        if let Ok(dec) = B64.decode(&compact) {
            if let Ok(s) = String::from_utf8(dec) {
                if s.contains("[Interface]") || s.contains("wireguard://") {
                    text = s;
                }
            }
        }
    }

    let mut servers = Vec::new();
    let mut default_priv = None;
    let mut template_conf = None;

    // 1. Extract all wireguard:// URIs (even embedded inside messy Telegram posts!)
    static URI_RE: OnceLock<Regex> = OnceLock::new();
    let uri_re = URI_RE.get_or_init(|| Regex::new(r"wireguard://[^\s<>\]\)]+").unwrap());
    for m in uri_re.find_iter(&text) {
        if let Some(s) = parse_wireguard_uri(m.as_str()) {
            if default_priv.is_none() {
                default_priv = s.privkey.clone();
            }
            servers.push(s);
        }
    }

    // 1b. Extract official AmneziaVPN vpn:// URIs
    static VPN_RE: OnceLock<Regex> = OnceLock::new();
    let vpn_re = VPN_RE.get_or_init(|| Regex::new(r"vpn://[A-Za-z0-9_\-+/=]+").unwrap());
    for m in vpn_re.find_iter(&text) {
        if let Some(s) = parse_amnezia_vpn_uri(m.as_str()) {
            if default_priv.is_none() {
                default_priv = s.privkey.clone();
            }
            if template_conf.is_none() {
                template_conf = s.raw_conf.clone();
            }
            servers.push(s);
        }
    }

    // 2. Extract all [Interface] ... [Peer] blocks (works inside messy emoji/Persian Telegram posts!)
    let iface_positions: Vec<usize> = text
        .match_indices("[Interface]")
        .map(|(i, _)| i)
        .collect();
    for (idx, &start) in iface_positions.iter().enumerate() {
        let end = iface_positions.get(idx + 1).copied().unwrap_or(text.len());
        let block = &text[start..end];
        let hint = format!("Imported-{}", idx + 1);
        if let Some(s) = parse_conf_text(block, &hint) {
            if default_priv.is_none() {
                default_priv = s.privkey.clone();
            }
            if template_conf.is_none() {
                template_conf = s.raw_conf.clone();
            }
            servers.push(s);
        }
    }

    let servers = dedup_servers(servers);
    let desc = format!("Imported ({} servers)", servers.len());
    LoadedInputs {
        default_priv,
        template_conf,
        servers,
        description: desc,
    }
}

pub async fn fetch_all_subscriptions(subs: &[SubscriptionEntry]) -> LoadedInputs {
    let active: Vec<SubscriptionEntry> = subs
        .iter()
        .filter(|s| s.enabled && !s.url.trim().is_empty())
        .cloned()
        .collect();
    if active.is_empty() {
        return LoadedInputs {
            default_priv: None,
            template_conf: None,
            servers: Vec::new(),
            description: "No enabled subscriptions.".into(),
        };
    }

    let mut handles = Vec::new();
    for sub in active {
        handles.push(tokio::spawn(async move {
            let mut part = parse_clipboard_or_url(&sub.url).await;
            if !sub.name.trim().is_empty() {
                for s in &mut part.servers {
                    if s.name.starts_with("Imported-") || s.name.starts_with("WG-URI-") {
                        s.name = format!("{} - {}", sub.name.trim(), s.ip);
                    }
                }
            }
            part
        }));
    }

    let mut servers = Vec::new();
    let mut default_priv = None;
    let mut template_conf = None;
    let mut ok_subs = 0usize;

    for h in handles {
        if let Ok(part) = h.await {
            if !part.servers.is_empty() {
                ok_subs += 1;
                if default_priv.is_none() {
                    default_priv = part.default_priv;
                }
                if template_conf.is_none() {
                    template_conf = part.template_conf;
                }
                servers.extend(part.servers);
            }
        }
    }
    let servers = dedup_servers(servers);
    LoadedInputs {
        default_priv,
        template_conf,
        description: format!("Subscriptions: {ok_subs} active ({} unique servers)", servers.len()),
        servers,
    }
}

pub fn load_inputs_from_paths(sources: &[String]) -> LoadedInputs {
    if sources.len() == 1 {
        return load_inputs_from_path(&sources[0]);
    }
    let mut servers = Vec::new();
    let mut default_priv = None;
    let mut template_conf = None;
    let mut valid_sources = 0usize;

    for src in sources {
        let part = load_inputs_from_path(src);
        if !part.servers.is_empty() {
            valid_sources += 1;
            if default_priv.is_none() {
                default_priv = part.default_priv;
            }
            if template_conf.is_none() {
                template_conf = part.template_conf;
            }
            servers.extend(part.servers);
        }
    }
    let servers = dedup_servers(servers);
    let desc = if servers.is_empty() {
        String::new()
    } else {
        format!("Dropped {valid_sources} item(s) ({} unique servers)", servers.len())
    };
    LoadedInputs {
        default_priv,
        template_conf,
        servers,
        description: desc,
    }
}

pub fn load_inputs_from_path(source: &str) -> LoadedInputs {
    let p = Path::new(source);
    let mut servers = Vec::new();
    let mut default_priv = None;
    let mut template_conf = None;

    let is_skip_name = |name: &str| {
        let low = name.to_ascii_lowercase();
        low.starts_with("best_server")
            || low.starts_with("wg_export_")
            || low.starts_with("wg_active")
            || low.starts_with("wgscanneractive")
    };

    if p.is_file() {
        let ext = p
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if ext == "conf" {
            if let Ok(txt) = fs::read_to_string(p) {
                let stem = p.file_stem().and_then(|s| s.to_str()).unwrap_or("Config");
                if let Some(s) = parse_conf_text(&txt, stem) {
                    default_priv = s.privkey.clone();
                    template_conf = s.raw_conf.clone();
                    let desc = format!("Single .conf ({})", s.name);
                    return LoadedInputs {
                        default_priv,
                        template_conf,
                        servers: vec![s],
                        description: desc,
                    };
                }
            }
        } else if matches!(ext.as_str(), "png" | "jpg" | "jpeg" | "webp" | "bmp") {
            let payloads = decode_qr_image_file(p);
            let stem = p.file_stem().and_then(|s| s.to_str()).unwrap_or("QR-Server");
            for (idx, payload) in payloads.into_iter().enumerate() {
                let hint = if idx == 0 { stem.to_string() } else { format!("{stem}-{}", idx + 1) };
                let parsed = if payload.starts_with("wireguard://") {
                    parse_wireguard_uri(&payload)
                } else if payload.starts_with("vpn://") {
                    parse_amnezia_vpn_uri(&payload)
                } else {
                    parse_conf_text(&payload, &hint)
                };
                if let Some(s) = parsed {
                    if default_priv.is_none() {
                        default_priv = s.privkey.clone();
                    }
                    if template_conf.is_none() {
                        template_conf = s.raw_conf.clone();
                    }
                    servers.push(s);
                }
            }
            let servers = dedup_servers(servers);
            let desc = if servers.is_empty() {
                String::new()
            } else {
                format!("QR Image ({} server(s))", servers.len())
            };
            return LoadedInputs {
                default_priv,
                template_conf,
                servers,
                description: desc,
            };
        } else if ext == "zip" {
            if let Ok(file) = fs::File::open(p) {
                if let Ok(mut archive) = zip::ZipArchive::new(file) {
                    let max_entries = archive.len().min(5000);
                    for i in 0..max_entries {
                        if let Ok(entry) = archive.by_index(i) {
                            let fname = entry.name().to_string();
                            if entry.is_dir() || !fname.to_ascii_lowercase().ends_with(".conf") {
                                continue;
                            }
                            let bn = Path::new(&fname)
                                .file_name()
                                .and_then(|s| s.to_str())
                                .unwrap_or("");
                            if is_skip_name(bn) {
                                continue;
                            }
                            let mut txt = String::new();
                            if entry.take(256 * 1024).read_to_string(&mut txt).is_ok() {
                                let stem = Path::new(bn)
                                    .file_stem()
                                    .and_then(|s| s.to_str())
                                    .unwrap_or("Server");
                                if let Some(s) = parse_conf_text(&txt, stem) {
                                    if default_priv.is_none() {
                                        default_priv = s.privkey.clone();
                                        template_conf = s.raw_conf.clone();
                                    }
                                    servers.push(s);
                                }
                            }
                        }
                    }
                }
            }
            let servers = dedup_servers(servers);
            let desc = format!("ZIP ({} unique servers)", servers.len());
            return LoadedInputs {
                default_priv,
                template_conf,
                servers,
                description: desc,
            };
        }
    } else if p.is_dir() {
        let mut dirs = vec![p.to_path_buf()];
        let sub = p.join("configs");
        if sub.is_dir() {
            dirs.push(sub);
        }
        for d in dirs {
            if let Ok(rd) = fs::read_dir(&d) {
                let mut entries: Vec<_> = rd.flatten().collect();
                entries.sort_by_key(|e| e.file_name());
                for e in entries {
                    let ep = e.path();
                    if !ep.is_file() {
                        continue;
                    }
                    let bn = ep.file_name().and_then(|s| s.to_str()).unwrap_or("");
                    if !bn.to_ascii_lowercase().ends_with(".conf") || is_skip_name(bn) {
                        continue;
                    }
                    if let Ok(txt) = fs::read_to_string(&ep) {
                        let stem = ep.file_stem().and_then(|s| s.to_str()).unwrap_or("Server");
                        if let Some(s) = parse_conf_text(&txt, stem) {
                            if default_priv.is_none() {
                                default_priv = s.privkey.clone();
                                template_conf = s.raw_conf.clone();
                            }
                            servers.push(s);
                        }
                    }
                }
            }
        }
        // Fallback to first .zip in folder if no .conf files found
        if servers.is_empty() {
            if let Ok(rd) = fs::read_dir(p) {
                for e in rd.flatten() {
                    let ep = e.path();
                    let bn = ep
                        .file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or("")
                        .to_ascii_lowercase();
                    if ep.is_file()
                        && bn.ends_with(".zip")
                        && !bn.starts_with("wg_top5")
                        && !bn.starts_with("wg_best")
                        && !bn.starts_with("wg_wifi")
                        && !bn.starts_with("wg_complete")
                    {
                        let res = load_inputs_from_path(&ep.to_string_lossy());
                        if !res.servers.is_empty() {
                            return res;
                        }
                    }
                }
            }
        }
    }

    let servers = dedup_servers(servers);
    let desc = if servers.is_empty() {
        String::new()
    } else {
        format!(".conf files ({} unique servers)", servers.len())
    };
    LoadedInputs {
        default_priv,
        template_conf,
        servers,
        description: desc,
    }
}

pub fn expand_cidr_targets(
    text: &str,
    pubkey: &str,
    privkey: Option<&str>,
    limit: usize,
    label_prefix: &str,
) -> Vec<WgServer> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for tok in text.split(|c: char| c.is_whitespace() || c == ',' || c == ';') {
        let tok = tok.trim();
        if tok.is_empty() || tok.starts_with('#') {
            continue;
        }
        if tok.contains('/') {
            if let Ok(net) = tok.parse::<IpNet>() {
                for ip in net.hosts() {
                    let ips = ip.to_string();
                    if seen.insert(ips.clone()) {
                        out.push(WgServer {
                            name: format!("{label_prefix} {ips}"),
                            location: label_prefix.into(),
                            country: label_prefix.into(),
                            ip: ips,
                            ip_version: if ip.is_ipv6() { 6 } else { 4 },
                            pubkey: pubkey.into(),
                            privkey: privkey.map(|s| s.to_string()),
                            psk: None,
                            address: None,
                            default_port: None,
                            raw_conf: None,
                            has_awg: false,
                        });
                        if out.len() >= limit {
                            return out;
                        }
                    }
                }
            }
        } else if let Ok(ip) = tok.parse::<IpAddr>() {
            let ips = ip.to_string();
            if seen.insert(ips.clone()) {
                out.push(WgServer {
                    name: format!("{label_prefix} {ips}"),
                    location: label_prefix.into(),
                    country: label_prefix.into(),
                    ip: ips,
                    ip_version: if ip.is_ipv6() { 6 } else { 4 },
                    pubkey: pubkey.into(),
                    privkey: privkey.map(|s| s.to_string()),
                    psk: None,
                    address: None,
                    default_port: None,
                    raw_conf: None,
                    has_awg: false,
                });
                if out.len() >= limit {
                    return out;
                }
            }
        }
    }
    out
}

pub fn filter_servers_by_country(servers: &[WgServer], filter: &str) -> Vec<WgServer> {
    let f = filter.trim().to_ascii_lowercase();
    if f.is_empty() {
        return servers.to_vec();
    }
    let terms: Vec<&str> = f
        .split([',', ';', '|'])
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .collect();
    servers
        .iter()
        .filter(|s| {
            let hay = format!("{} {} {} {}", s.name, s.location, s.country, s.ip).to_ascii_lowercase();
            terms.iter().any(|t| hay.contains(t))
        })
        .cloned()
        .collect()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConfigHealthReport {
    pub total: usize,
    pub unique_privkeys: usize,
    pub bad_priv: usize,
    pub bad_pub: usize,
    pub with_psk: usize,
    pub with_awg: usize,
    pub ipv6_count: usize,
    pub native_ports: Vec<u16>,
    pub healthy: bool,
    pub issues: Vec<String>,
}

pub fn validate_configs_health(servers: &[WgServer], default_priv: Option<&str>) -> ConfigHealthReport {
    let mut bad_priv = 0;
    let mut bad_pub = 0;
    let mut with_psk = 0;
    let mut with_awg = 0;
    let mut ipv6_count = 0;
    let mut native_ports = HashSet::new();
    let mut unique_privs = HashSet::new();
    let mut issues = Vec::new();

    if let Some(dp) = default_priv {
        unique_privs.insert(dp.to_string());
        if decode_key32(dp).is_err() {
            bad_priv += 1;
            issues.push("Default PrivateKey is not a valid 32-byte X25519 key!".into());
        }
    }
    for s in servers {
        let pk = s.privkey.as_deref().or(default_priv);
        if let Some(k) = pk {
            unique_privs.insert(k.to_string());
            if decode_key32(k).is_err() {
                bad_priv += 1;
                if issues.len() < 8 {
                    issues.push(format!("Invalid PrivateKey in '{}'", s.name));
                }
            }
        } else {
            bad_priv += 1;
        }
        if decode_key32(&s.pubkey).is_err() {
            bad_pub += 1;
            if issues.len() < 8 {
                issues.push(format!("Invalid PublicKey in '{}'", s.name));
            }
        }
        if s.psk.is_some() {
            with_psk += 1;
        }
        if s.has_awg {
            with_awg += 1;
        }
        if s.ip_version == 6 || s.ip.contains(':') {
            ipv6_count += 1;
        }
        if let Some(p) = s.default_port {
            native_ports.insert(p);
        }
    }
    let mut ports_v: Vec<u16> = native_ports.into_iter().collect();
    ports_v.sort_unstable();
    ConfigHealthReport {
        total: servers.len(),
        unique_privkeys: unique_privs.len(),
        bad_priv,
        bad_pub,
        with_psk,
        with_awg,
        ipv6_count,
        native_ports: ports_v,
        healthy: bad_priv == 0 && bad_pub == 0 && !servers.is_empty(),
        issues,
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WarpRegistration {
    pub privkey: String,
    pub pubkey: String,
    pub peer_pubkey: String,
    pub address_v4: String,
    pub reserved: String,
}

pub async fn register_cloudflare_warp() -> Result<WarpRegistration, String> {
    let kp = generate_wg_keypair();
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(10))
        .user_agent("okhttp/3.12.1")
        .build()
        .map_err(|e| e.to_string())?;

    let tos = chrono::Utc::now().format("%Y-%m-%dT%H:%M:%S.000Z").to_string();
    let body = serde_json::json!({
        "key": kp.pubkey,
        "install_id": "",
        "fcm_token": "",
        "tos": tos,
        "model": "PC",
        "serial_number": "",
        "locale": "en_US"
    });
    let resp = client
        .post("https://api.cloudflareclient.com/v0a2158/reg")
        .header("CF-Client-Version", "a-6.10-2158")
        .json(&body)
        .send()
        .await
        .map_err(|e| format!("WARP API unreachable ({e})"))?;

    let v: serde_json::Value = resp.json().await.map_err(|e| e.to_string())?;
    let cfg = &v["config"];
    let addr_v4 = cfg["interface"]["addresses"]["v4"]
        .as_str()
        .unwrap_or("172.16.0.2");
    let addr_v4 = if addr_v4.contains('/') {
        addr_v4.to_string()
    } else {
        format!("{addr_v4}/32")
    };
    let peer_pub = cfg["peers"][0]["public_key"]
        .as_str()
        .unwrap_or(CLOUDFLARE_WARP_PUBKEY)
        .to_string();

    let mut reserved = "0,0,0".to_string();
    if let Some(cid) = cfg["client_id"].as_str() {
        if let Ok(raw) = B64.decode(cid) {
            if raw.len() >= 3 {
                reserved = format!("{},{},{}", raw[0], raw[1], raw[2]);
            }
        }
    }

    Ok(WarpRegistration {
        privkey: kp.privkey,
        pubkey: kp.pubkey,
        peer_pubkey: peer_pub,
        address_v4: addr_v4,
        reserved,
    })
}

pub fn generate_neighbor_slash24(row_ip: &str, pubkey: &str, privkey: &str) -> Result<Vec<WgServer>, String> {
    if row_ip.contains(':') {
        return Err("Neighbor /24 hunt supports IPv4 endpoints.".into());
    }
    let parts: Vec<&str> = row_ip.split('.').collect();
    if parts.len() != 4 {
        return Err("Invalid IPv4 address.".into());
    }
    let cidr = format!("{}.{}.{}.0/24", parts[0], parts[1], parts[2]);
    Ok(expand_cidr_targets(&cidr, pubkey, Some(privkey), 254, &format!("Sibling {cidr}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_messy_telegram_extractor_and_cidr() {
        let kp = generate_wg_keypair();
        let kp2 = generate_wg_keypair();
        let messy = format!(
            "🔥 کانفیگ رایگان وایرگارد @airezvm 🔥\n[Interface]\nPrivateKey = {}\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = {}\nEndpoint = 1.1.1.1:51820\nAllowedIPs = 0.0.0.0/0\n❤️",
            kp.privkey, kp2.pubkey
        );
        let res = parse_clipboard_or_url(&messy).await;
        assert_eq!(res.servers.len(), 1);
        assert_eq!(res.servers[0].ip, "1.1.1.1");
        assert_eq!(res.servers[0].default_port, Some(51820));
        let health = validate_configs_health(&res.servers, res.default_priv.as_deref());
        assert!(health.healthy);

        let cidrs = expand_cidr_targets("162.159.192.0/29\n162.159.193.1", CLOUDFLARE_WARP_PUBKEY, Some(&kp.privkey), 50, "WARP");
        assert_eq!(cidrs.len(), 7);

        // Multi-file drop merge & deduplication test
        let dir = std::env::temp_dir().join(format!("wg_drop_test_{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let f1 = dir.join("DE-Frankfurt.conf");
        let f2 = dir.join("NL-Amsterdam.conf");
        let f3 = dir.join("DE-Dup.conf");
        let kp3 = generate_wg_keypair();
        fs::write(&f1, format!("[Interface]\nPrivateKey = {}\n[Peer]\nPublicKey = {}\nEndpoint = 1.1.1.1:443\n", kp.privkey, kp2.pubkey)).unwrap();
        fs::write(&f2, format!("[Interface]\nPrivateKey = {}\n[Peer]\nPublicKey = {}\nEndpoint = 8.8.8.8:51820\n", kp.privkey, kp3.pubkey)).unwrap();
        fs::write(&f3, format!("[Interface]\nPrivateKey = {}\n[Peer]\nPublicKey = {}\nEndpoint = 1.1.1.1:443\n", kp.privkey, kp2.pubkey)).unwrap();

        let loaded = load_inputs_from_paths(&[
            f1.to_string_lossy().into_owned(),
            f2.to_string_lossy().into_owned(),
            f3.to_string_lossy().into_owned(),
        ]);
        let _ = fs::remove_dir_all(&dir);
        assert_eq!(loaded.servers.len(), 2, "Duplicate (ip, pubkey) across dropped files must be deduplicated");
        assert!(loaded.default_priv.is_some());
    }

    #[test]
    fn test_qr_image_roundtrip_and_amnezia_vpn_uri() {
        use image::{ImageBuffer, Luma};
        use qrcode::QrCode;
        use std::io::Cursor;

        let kp = generate_wg_keypair();
        let kp2 = generate_wg_keypair();
        let conf = format!(
            "[Interface]\nPrivateKey = {}\nAddress = 10.64.0.2/32\n[Peer]\nPublicKey = {}\nEndpoint = 1.1.1.1:443\nAllowedIPs = 0.0.0.0/0\n",
            kp.privkey, kp2.pubkey
        );
        // Generate real PNG QR image in memory and decode with rqrr
        let qr = QrCode::new(conf.as_bytes()).unwrap();
        let w = qr.width();
        let scale = 6usize;
        let pad = 24usize;
        let img_w = (w * scale + pad * 2) as u32;
        let mut img = ImageBuffer::from_pixel(img_w, img_w, Luma([255u8]));
        for y in 0..w {
            for x in 0..w {
                if qr[(x, y)] == qrcode::Color::Dark {
                    for dy in 0..scale {
                        for dx in 0..scale {
                            img.put_pixel((pad + x * scale + dx) as u32, (pad + y * scale + dy) as u32, Luma([0u8]));
                        }
                    }
                }
            }
        }
        let mut png_bytes = Vec::new();
        img.write_to(&mut Cursor::new(&mut png_bytes), image::ImageFormat::Png).unwrap();
        let decoded = decode_qr_image_bytes(&png_bytes);
        assert_eq!(decoded.len(), 1);
        let parsed = parse_conf_text(&decoded[0], "QR-Test").unwrap();
        assert_eq!(parsed.ip, "1.1.1.1");
        assert_eq!(parsed.default_port, Some(443));

        // Test AmneziaVPN vpn:// encode -> decode round-trip
        let srv = WgServer {
            name: "DE-Amnezia".into(),
            location: "Germany".into(),
            country: "Germany".into(),
            ip: "1.1.1.1".into(),
            ip_version: 4,
            pubkey: kp2.pubkey.clone(),
            privkey: Some(kp.privkey.clone()),
            psk: None,
            address: Some("10.64.0.2/32".into()),
            default_port: Some(51820),
            raw_conf: None,
            has_awg: true,
        };
        let row = crate::scanner::ScanRow {
            id: "1.1.1.1:51820".into(),
            score: 94.0, rank_grade: "S+".into(), mos: 4.4, gaming_badge: String::new(),
            crypto_status: "VERIFIED".into(), trust_pct: 100, ping_ms: 38.0, avg_ms: 39.0,
            p50_ms: 39.0, p95_ms: 42.0, p99_ms: 44.0, jitter_ms: 1.2, loss_pct: 0.0,
            burst_loss: 0, tested: true, port: 51820, name: srv.name.clone(),
            location: srv.location.clone(), country: srv.country.clone(), ip: srv.ip.clone(),
            favorite: false, blacklisted: false, awg_used: true, extra_open_ports: 0, server: srv,
        };
        let settings = crate::constants::AppSettings {
            awg_enabled: true,
            ..Default::default()
        };
        let vpn_uri = crate::exporters::build_amnezia_vpn_uri(None, &kp.privkey, &row, &settings).unwrap();
        assert!(vpn_uri.starts_with("vpn://"));
        let decoded_srv = parse_amnezia_vpn_uri(&vpn_uri).unwrap();
        assert_eq!(decoded_srv.ip, "1.1.1.1");
        assert_eq!(decoded_srv.default_port, Some(51820));
        assert!(decoded_srv.has_awg);
    }
}
