use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use pbkdf2::pbkdf2_hmac;
use rand::Rng;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::constants::{AppSettings, APP_VERSION, DEFAULT_PORTS};
use crate::crypto::{aead_decrypt, aead_encrypt};

const DPAPI_PREFIX: &str = "DPAPI:";
static STORAGE_LOCK: Mutex<()> = Mutex::new(());

pub fn get_exe_dir() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.to_path_buf()))
        .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")))
}

/// Zero-Clutter internal data directory (%APPDATA%\WGScannerUltimate on Windows).
/// Never writes settings.json or scan_history.json beside the EXE!
pub fn get_data_dir() -> PathBuf {
    let mut candidates = Vec::new();
    #[cfg(windows)]
    {
        for key in ["APPDATA", "LOCALAPPDATA"] {
            if let Ok(v) = std::env::var(key) {
                candidates.push(PathBuf::from(v).join("WGScannerUltimate"));
            }
        }
    }
    #[cfg(not(windows))]
    {
        if let Ok(home) = std::env::var("HOME") {
            candidates.push(PathBuf::from(home).join(".config").join("WGScannerUltimate"));
        }
    }
    candidates.push(std::env::temp_dir().join("WGScannerUltimate_Data"));

    for p in &candidates {
        if fs::create_dir_all(p).is_ok() {
            let probe = p.join(".write_probe");
            if fs::write(&probe, b"ok").is_ok() {
                let _ = fs::remove_file(&probe);
                return p.clone();
            }
        }
    }
    candidates.last().cloned().unwrap_or_else(std::env::temp_dir)
}

/// Zero-Clutter ephemeral temp directory (%TEMP%\WGScannerUltimate) for active tunnel .conf & Wi-Fi share packs.
pub fn get_temp_dir() -> PathBuf {
    let p = std::env::temp_dir().join("WGScannerUltimate");
    let _ = fs::create_dir_all(&p);
    p
}

#[cfg(windows)]
fn dpapi_protect(plaintext: &str) -> String {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{CryptProtectData, CRYPT_INTEGER_BLOB};

    if plaintext.is_empty() || plaintext.starts_with(DPAPI_PREFIX) {
        return plaintext.to_string();
    }
    let raw = plaintext.as_bytes();
    let blob_in = CRYPT_INTEGER_BLOB {
        cbData: raw.len() as u32,
        pbData: raw.as_ptr() as *mut u8,
    };
    let mut blob_out = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: std::ptr::null_mut(),
    };
    unsafe {
        if CryptProtectData(
            &blob_in,
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null_mut(),
            std::ptr::null(),
            0x01,
            &mut blob_out,
        ) != 0
        {
            let slice = std::slice::from_raw_parts(blob_out.pbData, blob_out.cbData as usize);
            let encoded = format!("{}{}", DPAPI_PREFIX, B64.encode(slice));
            LocalFree(blob_out.pbData as *mut core::ffi::c_void);
            return encoded;
        }
    }
    plaintext.to_string()
}

#[cfg(not(windows))]
fn dpapi_protect(plaintext: &str) -> String {
    plaintext.to_string()
}

#[cfg(windows)]
fn dpapi_unprotect(stored: &str) -> String {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{CryptUnprotectData, CRYPT_INTEGER_BLOB};

    if !stored.starts_with(DPAPI_PREFIX) {
        return stored.to_string();
    }
    let Ok(enc) = B64.decode(&stored[DPAPI_PREFIX.len()..]) else {
        return String::new();
    };
    let blob_in = CRYPT_INTEGER_BLOB {
        cbData: enc.len() as u32,
        pbData: enc.as_ptr() as *mut u8,
    };
    let mut blob_out = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: std::ptr::null_mut(),
    };
    unsafe {
        if CryptUnprotectData(
            &blob_in,
            std::ptr::null_mut(),
            std::ptr::null(),
            std::ptr::null_mut(),
            std::ptr::null(),
            0x01,
            &mut blob_out,
        ) != 0
        {
            let slice = std::slice::from_raw_parts(blob_out.pbData, blob_out.cbData as usize);
            let s = String::from_utf8_lossy(slice).into_owned();
            LocalFree(blob_out.pbData as *mut core::ffi::c_void);
            return s;
        }
    }
    String::new()
}

#[cfg(not(windows))]
fn dpapi_unprotect(stored: &str) -> String {
    if stored.starts_with(DPAPI_PREFIX) {
        String::new()
    } else {
        stored.to_string()
    }
}

fn atomic_write_json<T: Serialize>(path: &Path, data: &T) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let tmp = path.with_extension(format!("json.tmp.{}", std::process::id()));
    let json = serde_json::to_string_pretty(data).map_err(|e| e.to_string())?;
    fs::write(&tmp, json).map_err(|e| e.to_string())?;
    fs::rename(&tmp, path).or_else(|_| {
        let _ = fs::remove_file(path);
        fs::rename(&tmp, path)
    }).map_err(|e| e.to_string())
}

pub fn load_settings(data_dir: &Path) -> AppSettings {
    let _g = STORAGE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let path = data_dir.join("settings.json");
    let mut s = if let Ok(txt) = fs::read_to_string(&path) {
        serde_json::from_str::<AppSettings>(&txt).unwrap_or_default()
    } else {
        let def = AppSettings::default();
        let _ = atomic_write_json(&path, &def);
        def
    };
    s.router_pass = dpapi_unprotect(&s.router_pass);
    s.warp_privkey = dpapi_unprotect(&s.warp_privkey);
    if s.profiles.is_empty() {
        s.profiles
            .insert("Default".into(), get_exe_dir().to_string_lossy().into_owned());
    }
    if !s.profiles.contains_key(&s.active_profile) {
        if let Some(first) = s.profiles.keys().next().cloned() {
            s.active_profile = first;
        }
    }
    if s.ports.is_empty() || s.ports == [443, 80, 53, 123, 1194, 51820, 65142] {
        s.ports = DEFAULT_PORTS.to_vec();
    }
    s
}

pub fn save_settings(data_dir: &Path, settings: &AppSettings) -> Result<(), String> {
    let _g = STORAGE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut disk = settings.clone();
    if !disk.router_pass.is_empty() {
        disk.router_pass = dpapi_protect(&disk.router_pass);
    }
    if !disk.warp_privkey.is_empty() {
        disk.warp_privkey = dpapi_protect(&disk.warp_privkey);
    }
    atomic_write_json(&data_dir.join("settings.json"), &disk)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HistoryPortStat {
    pub replied: usize,
    pub total: usize,
    pub best_ms: Option<f64>,
    #[serde(default)]
    pub skipped: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HistoryTopEntry {
    pub score: f64,
    pub grade: String,
    pub ping_ms: f64,
    pub avg_ms: f64,
    pub p95_ms: f64,
    pub jitter_ms: f64,
    pub loss_pct: f64,
    pub port: u16,
    pub name: String,
    pub country: String,
    pub ip: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HistoryEntry {
    pub timestamp: String,
    pub hour: u32,
    pub isp: String,
    pub country_filter: String,
    pub awg_enabled: bool,
    pub elapsed_s: f64,
    pub answered_combos: usize,
    pub total_combos: usize,
    pub reachable_locations: usize,
    pub port_summary: HashMap<String, HistoryPortStat>,
    pub top5: Vec<HistoryTopEntry>,
}

pub fn load_history(data_dir: &Path) -> Vec<HistoryEntry> {
    let _g = STORAGE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let path = data_dir.join("scan_history.json");
    fs::read_to_string(&path)
        .ok()
        .and_then(|txt| serde_json::from_str::<Vec<HistoryEntry>>(&txt).ok())
        .unwrap_or_default()
}

pub fn append_history(data_dir: &Path, entry: HistoryEntry) -> Result<(), String> {
    let mut hist = load_history(data_dir);
    let _g = STORAGE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    hist.insert(0, entry);
    hist.truncate(500);
    atomic_write_json(&data_dir.join("scan_history.json"), &hist)
}

pub fn clear_history(data_dir: &Path) {
    let _g = STORAGE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _ = fs::remove_file(data_dir.join("scan_history.json"));
}

pub fn is_blacklisted(settings: &AppSettings, key: &str) -> bool {
    let Some(&exp) = settings.blacklist.get(key) else {
        return false;
    };
    if exp == 0.0 {
        return true;
    }
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs_f64();
    now < exp
}

pub fn parse_ports_str(text: &str) -> Vec<u16> {
    let mut out = Vec::new();
    for tok in text.split(|c: char| c.is_whitespace() || c == ',' || c == ';') {
        let t = tok.trim();
        if t.is_empty() {
            continue;
        }
        if let Some((a, b)) = t.split_once('-') {
            if let (Ok(lo), Ok(hi)) = (a.trim().parse::<u16>(), b.trim().parse::<u16>()) {
                let (start, end) = if lo <= hi { (lo, hi) } else { (hi, lo) };
                for p in start.max(1)..=end.min(start.saturating_add(256)) {
                    if !out.contains(&p) {
                        out.push(p);
                    }
                    if out.len() >= 512 {
                        break;
                    }
                }
            }
        } else if let Ok(p) = t.parse::<u16>() {
            if p >= 1 && !out.contains(&p) {
                out.push(p);
            }
        }
        if out.len() >= 512 {
            break;
        }
    }
    if out.is_empty() {
        DEFAULT_PORTS.to_vec()
    } else {
        out
    }
}

pub fn safe_filename(text: &str) -> String {
    let cleaned: String = text
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let trimmed = cleaned.trim_matches('_');
    if trimmed.is_empty() {
        "server".into()
    } else {
        trimmed.chars().take(55).collect()
    }
}

pub fn extract_country_from_name(name: &str) -> String {
    if let Some((a, _)) = name.split_once(" - ") {
        return a.trim().to_string();
    }
    if let Some((a, _)) = name.split_once('_') {
        return a.trim().to_string();
    }
    let s: String = name.trim().chars().take(24).collect();
    if s.is_empty() { "Unknown".into() } else { s }
}

#[derive(Debug, Serialize, Deserialize)]
struct VaultPayload {
    version: String,
    exported_at: String,
    settings: AppSettings,
    history: Vec<HistoryEntry>,
}

pub fn export_encrypted_vault(data_dir: &Path, password: &str, out_path: &Path) -> Result<(), String> {
    if password.len() < 4 {
        return Err("Password must be at least 4 characters.".into());
    }
    let payload = VaultPayload {
        version: APP_VERSION.into(),
        exported_at: chrono::Local::now().to_rfc3339(),
        settings: load_settings(data_dir),
        history: load_history(data_dir),
    };
    let raw = serde_json::to_vec(&payload).map_err(|e| e.to_string())?;
    let mut rng = rand::thread_rng();
    let mut salt = [0u8; 16];
    let mut nonce = [0u8; 12];
    rng.fill(&mut salt);
    rng.fill(&mut nonce);

    let mut key = [0u8; 32];
    pbkdf2_hmac::<Sha256>(password.as_bytes(), &salt, 200_000, &mut key);
    let ct = aead_encrypt(&key, &nonce, &raw, b"WGVAULT_V3");

    let mut blob = Vec::with_capacity(4 + 16 + 12 + ct.len());
    blob.extend_from_slice(b"WGV3");
    blob.extend_from_slice(&salt);
    blob.extend_from_slice(&nonce);
    blob.extend_from_slice(&ct);
    fs::write(out_path, blob).map_err(|e| e.to_string())
}

pub fn import_encrypted_vault(data_dir: &Path, password: &str, in_path: &Path) -> Result<(), String> {
    let blob = fs::read(in_path).map_err(|e| e.to_string())?;
    if blob.len() < 48 || (&blob[0..4] != b"WGV3" && &blob[0..4] != b"WGV2") {
        return Err("Not a valid WG Scanner Vault (.wgvault) file.".into());
    }
    let is_v3 = &blob[0..4] == b"WGV3";
    let salt = &blob[4..20];
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&blob[20..32]);
    let ct = &blob[32..];
    let iters = if is_v3 { 200_000 } else { 150_000 };
    let aad: &[u8] = if is_v3 { b"WGVAULT_V3" } else { b"WGVAULT_V2" };

    let mut key = [0u8; 32];
    pbkdf2_hmac::<Sha256>(password.as_bytes(), salt, iters, &mut key);
    let raw = aead_decrypt(&key, &nonce, ct, aad)?;
    let payload: VaultPayload = serde_json::from_slice(&raw).map_err(|e| e.to_string())?;
    save_settings(data_dir, &payload.settings)?;
    let _g = STORAGE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    atomic_write_json(&data_dir.join("scan_history.json"), &payload.history)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::constants::{DEEP_SINGLE_SERVER_PORTS, DISCOVERY_PORTS, WARP_DEFAULT_PORTS};

    #[test]
    fn test_ports_completeness_and_range_parser() {
        assert!(DEFAULT_PORTS.contains(&51820));
        assert!(DEFAULT_PORTS.contains(&443));
        assert!(DEFAULT_PORTS.contains(&2408));
        assert_eq!(DEFAULT_PORTS.len(), 16);
        assert_eq!(DISCOVERY_PORTS.len(), 36);
        assert_eq!(DEEP_SINGLE_SERVER_PORTS.len(), 64);
        assert_eq!(WARP_DEFAULT_PORTS.len(), 54);
        assert_eq!(parse_ports_str("443, 51820-51822, 443"), vec![443, 51820, 51821, 51822]);
    }
}
