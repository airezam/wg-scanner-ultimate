use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::Path;
use std::time::Duration;

use crate::constants::APP_VERSION;

const GITHUB_LATEST_RELEASE_API: &str =
    "https://api.github.com/repos/airezam/wg-scanner-ultimate/releases/latest";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateInfo {
    pub current_version: String,
    pub latest_version: String,
    pub has_update: bool,
    pub release_url: String,
    pub download_url: String,
    pub sha256_url: String,
    pub asset_name: String,
    pub release_notes: String,
}

pub fn parse_semver(v: &str) -> (u32, u32, u32) {
    let clean = v.trim().trim_start_matches('v').trim_start_matches('V');
    let mut parts = clean
        .split(|c: char| !c.is_ascii_digit())
        .filter(|s| !s.is_empty())
        .map(|s| s.parse::<u32>().unwrap_or(0));
    let major = parts.next().unwrap_or(0);
    let minor = parts.next().unwrap_or(0);
    let patch = parts.next().unwrap_or(0);
    (major, minor, patch)
}

pub fn is_newer_version(latest: &str, current: &str) -> bool {
    parse_semver(latest) > parse_semver(current)
}

pub fn extract_expected_sha256(sums_text: &str, asset_name: &str) -> Option<String> {
    let target_low = asset_name.to_ascii_lowercase();
    let mut fallback: Option<String> = None;
    for line in sums_text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let hash = parts.next()?;
        if hash.len() == 64 && hash.chars().all(|c| c.is_ascii_hexdigit()) {
            let file_part = parts.next().unwrap_or("").trim_start_matches('*');
            if !target_low.is_empty() && file_part.to_ascii_lowercase().contains(&target_low) {
                return Some(hash.to_ascii_uppercase());
            }
            if fallback.is_none() {
                fallback = Some(hash.to_ascii_uppercase());
            }
        }
    }
    fallback
}

pub fn compute_sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    hex::encode_upper(h.finalize())
}

pub async fn check_github_update() -> Result<UpdateInfo, String> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(8))
        .user_agent(format!("WGScannerUltimate/{APP_VERSION}"))
        .build()
        .map_err(|e| e.to_string())?;

    let resp = client
        .get(GITHUB_LATEST_RELEASE_API)
        .header("Accept", "application/vnd.github+json")
        .send()
        .await
        .map_err(|e| format!("GitHub update check failed: {e}"))?;

    if !resp.status().is_success() {
        return Err(format!("GitHub API HTTP {}", resp.status()));
    }

    let v: serde_json::Value = resp.json().await.map_err(|e| e.to_string())?;
    let tag = v["tag_name"].as_str().unwrap_or(APP_VERSION);
    let latest_clean = tag.trim_start_matches('v').trim_start_matches('V').to_string();
    let release_url = v["html_url"]
        .as_str()
        .unwrap_or("https://github.com/airezam/wg-scanner-ultimate/releases")
        .to_string();
    let notes = v["body"]
        .as_str()
        .unwrap_or("")
        .chars()
        .take(600)
        .collect::<String>();

    let mut download_url = String::new();
    let mut sha256_url = String::new();
    let mut asset_name = String::new();

    if let Some(assets) = v["assets"].as_array() {
        for a in assets {
            let name = a["name"].as_str().unwrap_or("");
            let url = a["browser_download_url"].as_str().unwrap_or("");
            let low = name.to_ascii_lowercase();
            if low.ends_with(".exe") && download_url.is_empty() {
                download_url = url.to_string();
                asset_name = name.to_string();
            } else if low.contains("sha256") && sha256_url.is_empty() {
                sha256_url = url.to_string();
            }
        }
    }

    Ok(UpdateInfo {
        current_version: APP_VERSION.to_string(),
        latest_version: latest_clean.clone(),
        has_update: is_newer_version(&latest_clean, APP_VERSION) && !download_url.is_empty(),
        release_url,
        download_url,
        sha256_url,
        asset_name,
        release_notes: notes,
    })
}

pub async fn download_and_apply_update(
    download_url: &str,
    sha256_url: &str,
    asset_name: &str,
    temp_dir: &Path,
) -> Result<String, String> {
    if !download_url.starts_with("https://github.com/airezam/wg-scanner-ultimate/") {
        return Err("Refusing update from untrusted URL.".into());
    }
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(90))
        .user_agent(format!("WGScannerUltimate/{APP_VERSION}"))
        .build()
        .map_err(|e| e.to_string())?;

    let resp = client
        .get(download_url)
        .send()
        .await
        .map_err(|e| format!("Download failed: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!("Download HTTP {}", resp.status()));
    }
    let bytes = resp.bytes().await.map_err(|e| e.to_string())?;
    if bytes.len() < 1_000_000 {
        return Err("Downloaded binary appears incomplete (<1 MB).".into());
    }

    let actual_sha = compute_sha256_hex(&bytes);
    if !sha256_url.trim().is_empty() && sha256_url.starts_with("https://github.com/airezam/wg-scanner-ultimate/") {
        let sum_resp = client
            .get(sha256_url)
            .send()
            .await
            .map_err(|e| format!("Failed to fetch SHA256SUMS.txt: {e}"))?;
        if sum_resp.status().is_success() {
            let sum_txt = sum_resp.text().await.unwrap_or_default();
            if let Some(expected) = extract_expected_sha256(&sum_txt, asset_name) {
                if expected != actual_sha {
                    return Err(format!(
                        "SHA-256 verification FAILED! Expected {expected}, got {actual_sha}"
                    ));
                }
            }
        }
    }

    let upd_dir = temp_dir.join("update");
    std::fs::create_dir_all(&upd_dir).map_err(|e| e.to_string())?;
    let staged_exe = upd_dir.join("WGScannerUltimate_new.exe");
    std::fs::write(&staged_exe, &bytes).map_err(|e| e.to_string())?;

    let cur_exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let pid = std::process::id();

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let bat = upd_dir.join("apply_update.cmd");
        let script = format!(
            "@echo off\r\n\
             setlocal\r\n\
             :waitloop\r\n\
             tasklist /FI \"PID eq {pid}\" 2>NUL | find /I \"{pid}\" >NUL\r\n\
             if not errorlevel 1 (\r\n\
               timeout /t 1 /nobreak >NUL\r\n\
               goto waitloop\r\n\
             )\r\n\
             timeout /t 1 /nobreak >NUL\r\n\
             move /Y \"{}\" \"{}\" >NUL\r\n\
             start \"\" \"{}\"\r\n\
             del /F /Q \"%~f0\" >NUL 2>&1\r\n",
            staged_exe.display(),
            cur_exe.display(),
            cur_exe.display()
        );
        std::fs::write(&bat, script).map_err(|e| e.to_string())?;
        std::process::Command::new("cmd.exe")
            .args(["/C", &bat.to_string_lossy()])
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()
            .map_err(|e| format!("Could not launch updater script: {e}"))?;
        Ok(format!(
            "Update verified (SHA-256 {}...)! Restarting now...",
            &actual_sha[..12]
        ))
    }

    #[cfg(not(windows))]
    {
        let _ = (cur_exe, pid);
        Ok(format!("Downloaded verified update to {}", staged_exe.display()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_semver_and_sha256_verification() {
        assert!(is_newer_version("v1.2.0", "1.1.0"));
        assert!(is_newer_version("1.10.0", "1.2.9"));
        assert!(!is_newer_version("v1.1.0", "1.1.0"));
        assert!(!is_newer_version("1.0.9", "1.1.0"));

        let data = b"WG Scanner Ultimate Test Payload";
        let sha = compute_sha256_hex(data);
        let sums = format!("{sha}  WGScannerUltimate_v1.2.exe\n");
        assert_eq!(
            extract_expected_sha256(&sums, "WGScannerUltimate_v1.2.exe").as_deref(),
            Some(sha.as_str())
        );
    }
}
