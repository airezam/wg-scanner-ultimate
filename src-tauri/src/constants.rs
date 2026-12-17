use serde::{Deserialize, Serialize};
use std::collections::HashMap;

pub const APP_NAME: &str = "WG Scanner Ultimate";
pub const APP_VERSION: &str = "1.3.0";
pub const CREATOR_NAME: &str = "Alireza Derakhshani";
pub const CREATOR_ROLE: &str = "Creator & Lead Developer";
pub const CREATOR_HANDLE: &str = "@airezvm";
pub const CREATOR_URL: &str = "https://t.me/airezvm";
pub const CREATOR_INSTAGRAM_HANDLE: &str = "@airezam";
pub const CREATOR_INSTAGRAM_URL: &str = "https://instagram.com/airezam";
pub const CREATOR_GITHUB_HANDLE: &str = "@airezam";
pub const CREATOR_GITHUB_URL: &str = "https://github.com/airezam";
pub const CREATOR_TAGLINE: &str = "made with ❤️ by @airezvm";

pub const CONSTRUCTION: &[u8] = b"Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s";
pub const IDENTIFIER: &[u8] = b"WireGuard v1 zx2c4 Jason@zx2c4.com";
pub const LABEL_MAC1: &[u8] = b"mac1----";
pub const TAI64_EPOCH: u64 = 0x4000_0000_0000_000A;

pub const CLOUDFLARE_WARP_PUBKEY: &str = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=";

pub const DEFAULT_PORTS: &[u16] = &[
    443, 80, 53, 123, 1194, 51820, 65142, 2408, 500, 4500, 1701, 2083, 4433, 8080, 8443, 5349,
];
pub const DISCOVERY_PORTS: &[u16] = &[
    443, 80, 53, 123, 1194, 51820, 65142, 2408, 500, 4500, 1701, 2083, 2087, 2096, 4433, 5349,
    8080, 8443, 854, 859, 864, 878, 880, 890, 903, 908, 1195, 1337, 2049, 2050, 3478, 4000, 5060,
    51821, 51822, 58237,
];
pub const DEEP_SINGLE_SERVER_PORTS: &[u16] = &[
    443, 80, 53, 123, 1194, 51820, 65142, 2408, 500, 4500, 1701, 2083, 2087, 2096, 4433, 5349,
    8080, 8443, 854, 859, 864, 878, 880, 890, 891, 894, 903, 908, 928, 934, 939, 942, 943, 945,
    946, 955, 968, 987, 988, 1002, 1010, 1014, 1018, 1070, 1074, 1180, 1195, 1196, 1337, 1637,
    1843, 2049, 2050, 2371, 2506, 3074, 3478, 4000, 5060, 10000, 48574, 51821, 51822, 58237,
];
pub const WARP_DEFAULT_PORTS: &[u16] = &[
    2408, 1701, 500, 4500, 854, 859, 864, 878, 880, 890, 891, 894, 903, 908, 928, 934, 939, 942,
    943, 945, 946, 955, 968, 987, 988, 1002, 1010, 1014, 1018, 1070, 1074, 1180, 1387, 1843, 2371,
    2506, 3138, 3476, 3581, 3854, 4177, 4198, 4233, 5279, 5956, 7103, 7152, 7156, 7281, 7559,
    8319, 8742, 8854, 8886,
];

pub const LAN_BYPASS_CIDRS: &[&str] = &[
    "10.0.0.0/8",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "224.0.0.0/4",
    "255.255.255.255/32",
];

pub const IRAN_BYPASS_CIDRS: &[&str] = &[
    "2.144.0.0/14",
    "2.176.0.0/12",
    "5.22.0.0/17",
    "5.52.0.0/16",
    "5.106.0.0/16",
    "5.112.0.0/12",
    "5.160.0.0/16",
    "5.190.0.0/16",
    "5.200.0.0/15",
    "5.208.0.0/13",
    "31.2.128.0/17",
    "31.56.0.0/14",
    "37.98.0.0/16",
    "37.156.0.0/16",
    "37.254.0.0/15",
    "46.209.0.0/16",
    "78.38.0.0/15",
    "79.127.0.0/17",
    "80.191.0.0/16",
    "85.15.0.0/17",
    "85.185.0.0/16",
    "89.165.0.0/17",
    "91.98.0.0/15",
    "91.133.128.0/17",
    "94.182.0.0/15",
    "151.232.0.0/13",
    "178.131.0.0/16",
    "185.51.200.0/22",
    "185.143.232.0/22",
    "185.204.196.0/22",
    "188.158.0.0/15",
    "194.225.0.0/16",
    "217.218.0.0/15",
];

pub const ANTI_SANCTION_DNS: &[(&str, &str, &str)] = &[
    ("Shecan (Anti-Sanction)", "178.22.122.100", "185.51.200.2"),
    ("Electro (Gaming & Dev)", "78.157.42.100", "78.157.42.101"),
    ("Radar Game (Gaming)", "10.202.10.10", "10.202.10.11"),
    ("403.online (Dev/AI)", "10.202.10.202", "10.202.10.102"),
    ("Begzar (Anti-Sanction)", "185.55.226.26", "185.55.225.25"),
    ("Cloudflare (Global Fast)", "1.1.1.1", "1.0.0.1"),
    ("ControlD (Unfiltered)", "76.76.2.0", "76.76.10.0"),
    ("Google Public DNS", "8.8.8.8", "8.8.4.4"),
];

pub const ENCRYPTED_DNS_PROVIDERS: &[(&str, &str, &str, u16)] = &[
    ("Cloudflare", "https://1.1.1.1/dns-query", "1.1.1.1", 853),
    ("Google", "https://dns.google/dns-query", "8.8.8.8", 853),
    ("Quad9", "https://dns.quad9.net/dns-query", "9.9.9.9", 853),
    ("AdGuard", "https://dns.adguard-dns.com/dns-query", "94.140.14.14", 853),
    ("ControlD", "https://freedns.controld.com/p0", "76.76.2.0", 853),
];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AwgParams {
    #[serde(rename = "Jc", default)]
    pub jc: String,
    #[serde(rename = "Jmin", default)]
    pub jmin: String,
    #[serde(rename = "Jmax", default)]
    pub jmax: String,
    #[serde(rename = "S1", default)]
    pub s1: String,
    #[serde(rename = "S2", default)]
    pub s2: String,
    #[serde(rename = "H1", default = "default_h1")]
    pub h1: String,
    #[serde(rename = "H2", default = "default_h2")]
    pub h2: String,
    #[serde(rename = "H3", default = "default_h3")]
    pub h3: String,
    #[serde(rename = "H4", default = "default_h4")]
    pub h4: String,
    #[serde(rename = "I1", default)]
    pub i1: String,
}

fn default_h1() -> String { "1".into() }
fn default_h2() -> String { "2".into() }
fn default_h3() -> String { "3".into() }
fn default_h4() -> String { "4".into() }

impl Default for AwgParams {
    fn default() -> Self {
        Self {
            jc: "4".into(),
            jmin: "40".into(),
            jmax: "70".into(),
            s1: "0".into(),
            s2: "0".into(),
            h1: "1".into(),
            h2: "2".into(),
            h3: "3".into(),
            h4: "4".into(),
            i1: String::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SubscriptionEntry {
    pub name: String,
    pub url: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IspProfile {
    pub ports: Vec<u16>,
    pub mtu_value: String,
    pub awg_enabled: bool,
    pub awg_params: AwgParams,
    pub preset: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AppSettings {
    pub theme: String,
    pub language: String,
    pub preset: String,
    pub ports: Vec<u16>,
    pub rate_pps: u32,
    pub timeout_s: f64,
    pub fast_skip: bool,
    pub fast_skip_after: usize,
    pub stability_test: bool,
    pub stability_top_n: usize,
    pub stability_probes: usize,
    pub top_n: usize,
    pub isp_name: String,
    pub country_filter: String,
    pub auto_export_best: bool,
    pub smart_port_priority: bool,
    pub stealth_pacing: bool,
    pub native_endpoint_ports: bool,
    pub group_best_port: bool,
    pub diverse_failover: bool,
    pub quality_guard_max_ms: f64,
    pub quality_guard_verified_only: bool,
    pub auto_clear_clipboard: bool,
    pub privacy_mode: bool,
    pub compact_rows: bool,
    pub dns_profile: String,
    pub custom_dns: String,
    pub mtu_value: String,
    pub lan_bypass: bool,
    pub iran_bypass: bool,
    pub split_excludes: String,
    pub awg_enabled: bool,
    pub awg_params: AwgParams,
    pub warp_privkey: String,
    pub warp_address: String,
    pub warp_reserved: String,
    pub router_host: String,
    pub router_port: String,
    pub router_user: String,
    pub router_pass: String,
    pub router_iface: String,
    pub router_peer_comment: String,
    pub router_method: String,
    pub target_hosts: String,
    pub hot_swap_enabled: bool,
    pub watchdog_enabled: bool,
    pub safe_mode_enabled: bool,
    pub safe_processes: String,
    pub sniper_interval_s: u64,
    pub blacklist_cooldown_min: u64,
    pub scheduler_enabled: bool,
    pub scheduler_interval_min: u64,
    pub autopilot_enabled: bool,
    pub sound_alerts: bool,
    pub minimize_to_tray: bool,
    pub run_at_startup: bool,
    pub active_profile: String,
    pub profiles: HashMap<String, String>,
    pub favorites: Vec<String>,
    pub blacklist: HashMap<String, f64>,
    pub server_tags: HashMap<String, Vec<String>>,
    pub server_notes: HashMap<String, String>,
    pub per_isp_profiles: HashMap<String, IspProfile>,
    // v1.2 / v1.3 additions
    pub smart_rename: bool,
    pub lite_mode: bool,
    pub onboarding_done: bool,
    pub check_updates_on_start: bool,
    pub subscriptions: Vec<SubscriptionEntry>,
    pub auto_refresh_subs: bool,
    pub tray_monitor_enabled: bool,
    pub tray_monitor_interval_min: u64,
    pub global_hotkey_enabled: bool,
    pub scheduler_time_hhmm: String,
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            theme: "Cyber Matrix".into(),
            language: "EN".into(),
            preset: "Daily / Fast".into(),
            ports: DEFAULT_PORTS.to_vec(),
            rate_pps: 350,
            timeout_s: 2.0,
            fast_skip: true,
            fast_skip_after: 30,
            stability_test: true,
            stability_top_n: 14,
            stability_probes: 5,
            top_n: 30,
            isp_name: "Wi-Fi".into(),
            country_filter: String::new(),
            auto_export_best: false,
            smart_port_priority: true,
            stealth_pacing: false,
            native_endpoint_ports: true,
            group_best_port: false,
            diverse_failover: true,
            quality_guard_max_ms: 260.0,
            quality_guard_verified_only: true,
            auto_clear_clipboard: true,
            privacy_mode: false,
            compact_rows: false,
            dns_profile: "Cloudflare (1.1.1.1)".into(),
            custom_dns: "1.1.1.1, 1.0.0.1".into(),
            mtu_value: "Auto".into(),
            lan_bypass: true,
            iran_bypass: false,
            split_excludes: String::new(),
            awg_enabled: false,
            awg_params: AwgParams::default(),
            warp_privkey: String::new(),
            warp_address: "172.16.0.2/32".into(),
            warp_reserved: "0,0,0".into(),
            router_host: "192.168.88.1".into(),
            router_port: "443".into(),
            router_user: "admin".into(),
            router_pass: String::new(),
            router_iface: "wireguard1".into(),
            router_peer_comment: "wg-scanner".into(),
            router_method: "REST API (HTTPS)".into(),
            target_hosts: "chatgpt.com, gemini.google.com, discord.com, api.telegram.org".into(),
            hot_swap_enabled: true,
            watchdog_enabled: false,
            safe_mode_enabled: true,
            safe_processes: "VALORANT-Win64-Shipping.exe, cs2.exe, dota2.exe, FortniteClient-Win64-Shipping.exe, obs64.exe".into(),
            sniper_interval_s: 30,
            blacklist_cooldown_min: 60,
            scheduler_enabled: false,
            scheduler_interval_min: 120,
            autopilot_enabled: false,
            sound_alerts: true,
            minimize_to_tray: true,
            run_at_startup: false,
            active_profile: "Default".into(),
            profiles: HashMap::new(),
            favorites: Vec::new(),
            blacklist: HashMap::new(),
            server_tags: HashMap::new(),
            server_notes: HashMap::new(),
            per_isp_profiles: HashMap::new(),
            smart_rename: true,
            lite_mode: false,
            onboarding_done: false,
            check_updates_on_start: true,
            subscriptions: Vec::new(),
            auto_refresh_subs: false,
            tray_monitor_enabled: false,
            tray_monitor_interval_min: 10,
            global_hotkey_enabled: true,
            scheduler_time_hhmm: String::new(),
        }
    }
}

pub fn dns_preset_value(name: &str) -> Option<&'static str> {
    match name {
        "Cloudflare (1.1.1.1)" => Some("1.1.1.1, 1.0.0.1"),
        "Google (8.8.8.8)" => Some("8.8.8.8, 8.8.4.4"),
        "AdGuard Ad-Block" => Some("94.140.14.14, 94.140.15.15"),
        "Quad9 (9.9.9.9)" => Some("9.9.9.9, 149.112.112.112"),
        "ControlD (76.76.2.0)" => Some("76.76.2.0, 76.76.10.0"),
        "Cloudflare Security" => Some("1.1.1.2, 1.0.0.2"),
        "Keep Original" => Some(""),
        _ => None,
    }
}

pub fn game_route_targets(preset: &str) -> Vec<(&'static str, &'static str, u16)> {
    match preset {
        "Valorant / Riot (EU & Middle East)" => vec![
            ("Riot Frankfurt (EU)", "162.249.72.1", 443),
            ("Riot Bahrain / ME", "99.83.136.104", 443),
            ("Riot Paris", "162.249.74.1", 443),
            ("Riot Istanbul", "162.249.75.1", 443),
        ],
        "CS2 / Valve Steam (EU & Dubai)" => vec![
            ("Valve Frankfurt", "155.133.226.68", 27015),
            ("Valve Vienna", "146.66.155.1", 27015),
            ("Valve Dubai", "185.25.183.1", 27015),
            ("Steam Store", "store.steampowered.com", 443),
        ],
        "Fortnite / AWS Gaming" => vec![
            ("AWS Frankfurt", "dynamodb.eu-central-1.amazonaws.com", 443),
            ("AWS Bahrain (ME)", "dynamodb.me-south-1.amazonaws.com", 443),
            ("AWS UAE (Dubai)", "dynamodb.me-central-1.amazonaws.com", 443),
            ("AWS London", "dynamodb.eu-west-2.amazonaws.com", 443),
        ],
        "Call of Duty / EA FC / PSN" => vec![
            ("Activision / CoD", "www.callofduty.com", 443),
            ("EA Servers", "accounts.ea.com", 443),
            ("PlayStation Network", "auth.api.sonyentertainmentnetwork.com", 443),
            ("Xbox Live", "xboxlive.com", 443),
        ],
        _ => vec![
            ("Telegram DC1 (US)", "149.154.175.53", 443),
            ("Telegram DC2 (NL)", "149.154.167.51", 443),
            ("Telegram DC4 (NL)", "149.154.167.91", 443),
            ("Telegram DC5 (SG)", "91.108.56.130", 443),
            ("Discord Gateway", "discord.com", 443),
            ("YouTube", "www.youtube.com", 443),
        ],
    }
}
