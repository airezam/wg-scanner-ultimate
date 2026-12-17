pub mod cli;
pub mod constants;
pub mod crypto;
pub mod diagnostics;
pub mod exporters;
pub mod importer;
pub mod scanner;
pub mod storage;
pub mod tunnel;
pub mod updater;

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use tauri::menu::{Menu, MenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Emitter, Manager, State};

use constants::{
    AppSettings, AwgParams, SubscriptionEntry, APP_NAME, APP_VERSION, CLOUDFLARE_WARP_PUBKEY,
    CREATOR_GITHUB_HANDLE, CREATOR_GITHUB_URL, CREATOR_HANDLE, CREATOR_INSTAGRAM_HANDLE,
    CREATOR_INSTAGRAM_URL, CREATOR_NAME, CREATOR_ROLE, CREATOR_TAGLINE, CREATOR_URL,
    DISCOVERY_PORTS,
};
use crypto::{
    analyze_awg_stealth, derive_pubkey_from_priv, generate_valid_awg_params, generate_wg_keypair,
    AwgConfig, AwgStealthReport, KeypairResult,
};
use diagnostics::{
    auto_detect_isp, batch_lookup_geoip, benchmark_anti_sanction_dns, benchmark_encrypted_dns,
    check_cloudflare_colo, check_dual_stack, check_ipv6_leak, check_tls_mtu_sanity,
    compute_consistent_ips, compute_isp_advisor, compute_isp_comparison_matrix,
    compute_server_history, deep_verify_burst, detect_optimal_mtu, flush_windows_dns_cache,
    quick_full_speed_probe, rank_tunnel_benchmarks, resolve_domains_to_cidrs,
    restore_windows_adapter_dhcp, run_bufferbloat_test, run_dpi_analyzer, run_game_route_profiler,
    run_packet_policing_probe, run_readiness_matrix, run_speed_curve_test,
    set_windows_adapter_dns, trace_route_hops, AntiSanctionDnsRow, BufferbloatResult,
    BurstVerifyRow, ColoInfo, DpiReport, EncryptedDnsRow, FullSpeedProbe, GameRouteRow, GeoIpInfo,
    IspComparisonMatrix, IspInfo, PolicingRow, ReadinessItem, ServerHistoryReport,
    SpeedCurveResult, TraceHop, TunnelBenchRow,
};
use exporters::{
    build_amnezia_vpn_uri, build_clash_mihomo_yaml, build_hiddify_profile_json,
    build_nekobox_v2rayng_links, build_singbox_failover_json, build_telegram_summary,
    build_warp_in_warp_singbox, build_wireguard_conf, build_wireguard_uri, build_xray_wg_json,
    compute_conf_diff, create_complete_bundle_zip, create_configs_zip, export_clean_alive_zip,
    export_rows_csv, generate_mikrotik_failover_script, generate_router_scripts,
    inject_clean_ip_zip, make_history_entry, make_qr_matrix, move_dead_configs_in_folder,
    push_to_mikrotik_router, rollback_mikrotik_router, select_best_per_country,
    select_diverse_failover, start_wifi_quick_share,
};
use importer::{
    expand_cidr_targets, fetch_all_subscriptions, filter_servers_by_country,
    generate_neighbor_slash24, load_inputs_from_path, load_inputs_from_paths,
    parse_clipboard_or_url, register_cloudflare_warp, validate_configs_health, ConfigHealthReport,
    LoadedInputs, WarpRegistration, WgServer,
};
use scanner::{
    audit_account_keys, probe_single_handshake, run_awg_auto_tuner, run_scan_engine,
    run_single_server_port_matrix, run_smart_cidr_scan, AwgTunerResult, KeyAuditRow, ScanResult,
    ScanRow,
};
use storage::{
    append_history, clear_history, export_encrypted_vault, get_data_dir, get_exe_dir, get_temp_dir,
    import_encrypted_vault, load_history, load_settings, parse_ports_str, save_settings,
    HistoryEntry,
};
use tunnel::{
    connect_wireguard_tunnel, disable_firewall_killswitch, disconnect_wireguard_tunnel,
    enable_firewall_killswitch, find_wireguard_exe, get_running_processes, get_tunnel_telemetry,
    is_conf_associated, is_sendto_registered, is_windows_admin, register_conf_association,
    register_windows_sendto, relaunch_as_admin, send_windows_notification, set_windows_startup,
    spawn_global_hotkey_listener, try_forward_to_running_instance, SingleInstanceInfo,
    SingleInstanceMsg, TunnelTelemetry,
};
use updater::{check_github_update, download_and_apply_update, UpdateInfo};

pub struct AppState {
    pub data_dir: PathBuf,
    pub export_dir: PathBuf,
    pub temp_dir: PathBuf,
    pub cancel_flag: Arc<AtomicBool>,
    pub pause_flag: Arc<AtomicBool>,
    pub killswitch_armed: Arc<AtomicBool>,
    pub is_scanning: Arc<AtomicBool>,
    pub hotkey_enabled: Arc<AtomicBool>,
    pub loaded: Mutex<LoadedInputs>,
    pub last_scan: Mutex<Option<ScanResult>>,
    pub connected_row: Mutex<Option<ScanRow>>,
    pub pending_open_paths: Mutex<Vec<String>>,
}

#[derive(Serialize)]
struct BootPayload {
    app_name: &'static str,
    app_version: &'static str,
    creator_name: &'static str,
    creator_role: &'static str,
    creator_handle: &'static str,
    creator_url: &'static str,
    creator_ig_handle: &'static str,
    creator_ig_url: &'static str,
    creator_gh_handle: &'static str,
    creator_gh_url: &'static str,
    creator_tagline: &'static str,
    is_admin: bool,
    data_dir: String,
    temp_dir: String,
    settings: AppSettings,
    history: Vec<HistoryEntry>,
    isp_advisor: String,
}

#[tauri::command]
fn cmd_get_boot_state(state: State<'_, AppState>) -> BootPayload {
    let settings = load_settings(&state.data_dir);
    let history = load_history(&state.data_dir);
    let isp_advisor = compute_isp_advisor(&history);
    BootPayload {
        app_name: APP_NAME,
        app_version: APP_VERSION,
        creator_name: CREATOR_NAME,
        creator_role: CREATOR_ROLE,
        creator_handle: CREATOR_HANDLE,
        creator_url: CREATOR_URL,
        creator_ig_handle: CREATOR_INSTAGRAM_HANDLE,
        creator_ig_url: CREATOR_INSTAGRAM_URL,
        creator_gh_handle: CREATOR_GITHUB_HANDLE,
        creator_gh_url: CREATOR_GITHUB_URL,
        creator_tagline: CREATOR_TAGLINE,
        is_admin: is_windows_admin(),
        data_dir: state.data_dir.to_string_lossy().into_owned(),
        temp_dir: state.temp_dir.to_string_lossy().into_owned(),
        settings,
        history,
        isp_advisor,
    }
}

#[tauri::command]
fn cmd_save_settings(settings: AppSettings, state: State<'_, AppState>) -> Result<String, String> {
    let old = load_settings(&state.data_dir);
    save_settings(&state.data_dir, &settings)?;
    state.hotkey_enabled.store(settings.global_hotkey_enabled, Ordering::Relaxed);
    if settings.run_at_startup != old.run_at_startup {
        let _ = set_windows_startup(settings.run_at_startup);
    }
    Ok("Settings saved cleanly to %APPDATA%\\WGScannerUltimate (DPAPI-protected).".into())
}

#[tauri::command]
fn cmd_open_url(url: String) -> Result<(), String> {
    let trimmed = url.trim();
    if !(trimmed.starts_with("https://") || trimmed.starts_with("http://") || trimmed.starts_with("tg://")) {
        return Err("Only http://, https://, and tg:// links are allowed.".into());
    }
    open::that(trimmed).map_err(|e| e.to_string())
}

#[tauri::command]
fn cmd_elevate_admin(app: AppHandle) -> bool {
    if relaunch_as_admin() {
        app.exit(0);
        true
    } else {
        false
    }
}

#[tauri::command]
fn cmd_pick_source(kind: String, state: State<'_, AppState>) -> Option<String> {
    let d = rfd::FileDialog::new().set_directory(&state.export_dir);
    if kind == "folder" {
        d.pick_folder().map(|p| p.to_string_lossy().into_owned())
    } else {
        d.add_filter("WireGuard / QR Files", &["zip", "conf", "png", "jpg", "jpeg", "webp", "bmp"])
            .pick_file()
            .map(|p| p.to_string_lossy().into_owned())
    }
}

#[tauri::command]
fn cmd_load_source(path: String, state: State<'_, AppState>) -> LoadedInputs {
    let res = load_inputs_from_path(&path);
    *state.loaded.lock().unwrap_or_else(|e| e.into_inner()) = res.clone();
    res
}

#[tauri::command]
fn cmd_load_sources(paths: Vec<String>, state: State<'_, AppState>) -> LoadedInputs {
    let res = load_inputs_from_paths(&paths);
    if !res.servers.is_empty() {
        *state.loaded.lock().unwrap_or_else(|e| e.into_inner()) = res.clone();
    }
    res
}

#[tauri::command]
async fn cmd_import_clipboard(text: String, state: State<'_, AppState>) -> Result<LoadedInputs, String> {
    let res = parse_clipboard_or_url(&text).await;
    if res.servers.is_empty() {
        return Err("No valid WireGuard .conf, wireguard:// URI, Telegram post, or Subscription URL found.".into());
    }
    *state.loaded.lock().unwrap() = res.clone();
    Ok(res)
}

#[tauri::command]
fn cmd_merge_source(path: String, state: State<'_, AppState>) -> Result<LoadedInputs, String> {
    let extra = load_inputs_from_path(&path);
    if extra.servers.is_empty() {
        return Err("No valid WireGuard servers found in selected file.".into());
    }
    let mut cur = state.loaded.lock().unwrap();
    if cur.default_priv.is_none() {
        cur.default_priv = extra.default_priv;
    }
    if cur.template_conf.is_none() {
        cur.template_conf = extra.template_conf;
    }
    let mut seen: std::collections::HashSet<(String, String)> = cur
        .servers
        .iter()
        .map(|s| (s.ip.clone(), s.pubkey.clone()))
        .collect();
    for s in extra.servers {
        if seen.insert((s.ip.clone(), s.pubkey.clone())) {
            cur.servers.push(s);
        }
    }
    cur.description = format!("Merged ({} unique servers)", cur.servers.len());
    Ok(cur.clone())
}

#[derive(Deserialize)]
struct ScanRequest {
    settings: AppSettings,
    mode: String, // "full" | "favs" | "discover18" | "cidr" | "matrix32" | "neighbor24"
    #[serde(default)]
    cidr_text: String,
    #[serde(default)]
    cidr_pubkey: String,
    #[serde(default)]
    cidr_ports: String,
    #[serde(default)]
    target_row: Option<ScanRow>,
}

struct ScanRunGuard {
    is_scanning: Arc<AtomicBool>,
    pause_flag: Arc<AtomicBool>,
}

impl Drop for ScanRunGuard {
    fn drop(&mut self) {
        self.is_scanning.store(false, Ordering::SeqCst);
        self.pause_flag.store(false, Ordering::SeqCst);
    }
}

#[tauri::command]
async fn cmd_start_scan(
    req: ScanRequest,
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<ScanResult, String> {
    if state.is_scanning.swap(true, Ordering::SeqCst) {
        return Err("A scan is already running.".into());
    }
    let _guard = ScanRunGuard {
        is_scanning: state.is_scanning.clone(),
        pause_flag: state.pause_flag.clone(),
    };
    state.cancel_flag.store(false, Ordering::SeqCst);
    state.pause_flag.store(false, Ordering::SeqCst);

    let loaded = state.loaded.lock().unwrap_or_else(|e| e.into_inner()).clone();
    let mut eff_settings = req.settings.clone();
    let mut eff_priv = loaded.default_priv.clone().unwrap_or_default();
    if eff_priv.is_empty() && !eff_settings.warp_privkey.is_empty() {
        eff_priv = eff_settings.warp_privkey.clone();
    }

    let history = load_history(&state.data_dir);
    let cancel = state.cancel_flag.clone();
    let pause = state.pause_flag.clone();

    let app_hit = app.clone();
    let on_hit = move |h: scanner::LiveHitEvent| {
        let _ = app_hit.emit("scan-hit", h);
    };
    let app_st = app.clone();
    let on_stats = move |s: scanner::LiveStatsEvent| {
        let _ = app_st.emit("scan-stats", s);
    };

    let result: Result<ScanResult, String> = match req.mode.as_str() {
        "discover18" => {
            if loaded.servers.is_empty() || eff_priv.is_empty() {
                Err("Load WireGuard configs first.".into())
            } else {
                eff_settings.ports = DISCOVERY_PORTS.to_vec();
                eff_settings.smart_port_priority = false;
                let sample = &loaded.servers[..loaded.servers.len().min(20)];
                Ok(run_scan_engine(&eff_priv, sample, &eff_settings, &history, cancel, pause, on_hit, on_stats).await)
            }
        }
        "favs" => {
            let favs: std::collections::HashSet<&str> = eff_settings.favorites.iter().map(|s| s.as_str()).collect();
            let list: Vec<WgServer> = loaded
                .servers
                .iter()
                .filter(|s| favs.contains(s.ip.as_str()))
                .cloned()
                .collect();
            if list.is_empty() || eff_priv.is_empty() {
                Err("Pin favorite servers first (click ★ on any row).".into())
            } else {
                Ok(run_scan_engine(&eff_priv, &list, &eff_settings, &history, cancel, pause, on_hit, on_stats).await)
            }
        }
        "cidr" => {
            let pubk = if req.cidr_pubkey.trim().is_empty() {
                CLOUDFLARE_WARP_PUBKEY.to_string()
            } else {
                req.cidr_pubkey.trim().to_string()
            };
            let pk = if !eff_settings.warp_privkey.is_empty() {
                eff_settings.warp_privkey.clone()
            } else {
                eff_priv.clone()
            };
            if pk.is_empty() {
                Err("Need a PrivateKey — click 'Register Free WARP' or load a base .conf first.".into())
            } else {
                let pfx = if pubk == CLOUDFLARE_WARP_PUBKEY { "WARP Clean IP" } else { "CIDR Endpoint" };
                let targets = expand_cidr_targets(&req.cidr_text, &pubk, Some(&pk), 2048, pfx);
                if targets.is_empty() {
                    Err("Enter at least one valid IP or CIDR range.".into())
                } else {
                    eff_settings.ports = parse_ports_str(&req.cidr_ports);
                    eff_settings.smart_port_priority = false;
                    Ok(run_smart_cidr_scan(&pk, &targets, &eff_settings, cancel, pause, on_hit, on_stats).await)
                }
            }
        }
        "matrix32" => {
            let Some(row) = req.target_row else {
                return Err("Select a server first.".into());
            };
            let pk = row.server.privkey.clone().unwrap_or(eff_priv);
            Ok(run_single_server_port_matrix(&pk, &row.server, &eff_settings, cancel, pause, on_hit, on_stats).await)
        }
        "neighbor24" => {
            let Some(row) = req.target_row else {
                return Err("Select a server first.".into());
            };
            let pk = row.server.privkey.clone().unwrap_or(eff_priv);
            let targets = generate_neighbor_slash24(&row.ip, &row.server.pubkey, &pk)?;
            eff_settings.ports = vec![row.port];
            eff_settings.smart_port_priority = false;
            Ok(run_scan_engine(&pk, &targets, &eff_settings, &[], cancel, pause, on_hit, on_stats).await)
        }
        _ => {
            if loaded.servers.is_empty() || eff_priv.is_empty() {
                Err("Select a Folder, .zip, or Paste configs first.".into())
            } else {
                let filtered = filter_servers_by_country(&loaded.servers, &eff_settings.country_filter);
                if filtered.is_empty() {
                    Err(format!("No servers matched country filter '{}'.", eff_settings.country_filter))
                } else {
                    Ok(run_scan_engine(&eff_priv, &filtered, &eff_settings, &history, cancel, pause, on_hit, on_stats).await)
                }
            }
        }
    };

    let scan = result?;
    if !scan.cancelled {
        *state.last_scan.lock().unwrap_or_else(|e| e.into_inner()) = Some(scan.clone());
        let _ = append_history(&state.data_dir, make_history_entry(&scan, &eff_settings.isp_name, &eff_settings.country_filter));
        let _ = save_settings(&state.data_dir, &eff_settings);
    }
    Ok(scan)
}

#[tauri::command]
fn cmd_stop_scan(state: State<'_, AppState>) {
    state.cancel_flag.store(true, Ordering::SeqCst);
    state.pause_flag.store(false, Ordering::SeqCst);
}

#[tauri::command]
fn cmd_toggle_pause_scan(state: State<'_, AppState>) -> bool {
    let prev = state.pause_flag.load(Ordering::SeqCst);
    state.pause_flag.store(!prev, Ordering::SeqCst);
    !prev
}

#[tauri::command]
async fn cmd_connect_row(
    row: ScanRow,
    settings: AppSettings,
    state: State<'_, AppState>,
) -> Result<String, String> {
    let loaded = state.loaded.lock().unwrap_or_else(|e| e.into_inner()).clone();
    let privk = row
        .server
        .privkey
        .clone()
        .or(loaded.default_priv)
        .unwrap_or_else(|| settings.warp_privkey.clone());
    if privk.is_empty() {
        return Err("Missing PrivateKey.".into());
    }
    let conf = build_wireguard_conf(loaded.template_conf.as_deref(), &privk, &row, &settings, false);
    // Zero-Clutter: ephemeral active tunnel .conf lives ONLY in %TEMP%\WGScannerUltimate
    let active_path = state.temp_dir.join("WGScannerActive.conf");
    std::fs::write(&active_path, conf).map_err(|e| e.to_string())?;

    // Re-arm Kill-Switch for new endpoint BEFORE switching if Kill-Switch is active!
    if state.killswitch_armed.load(Ordering::SeqCst) {
        let ks_ip = row.ip.clone();
        let ks_port = row.port;
        let _ = tokio::task::spawn_blocking(move || enable_firewall_killswitch(&ks_ip, ks_port)).await;
    }

    let allow_hs = settings.hot_swap_enabled && !settings.awg_enabled;
    let has_psk = row.server.psk.as_ref().map(|s| !s.is_empty()).unwrap_or(false);
    let row_saved = row.clone();
    let msg = tokio::task::spawn_blocking(move || {
        connect_wireguard_tunnel(
            &active_path,
            "WGScannerActive",
            allow_hs,
            Some(&row.server.pubkey),
            Some(&row.ip),
            Some(row.port),
            has_psk,
        )
    })
    .await
    .map_err(|e| e.to_string())??;

    *state.connected_row.lock().unwrap_or_else(|e| e.into_inner()) = Some(row_saved);
    Ok(msg)
}

#[tauri::command]
async fn cmd_disconnect_tunnel(state: State<'_, AppState>) -> Result<String, String> {
    if state.killswitch_armed.swap(false, Ordering::SeqCst) {
        let _ = tokio::task::spawn_blocking(disable_firewall_killswitch).await;
    }
    *state.connected_row.lock().unwrap_or_else(|e| e.into_inner()) = None;
    let active_path = state.temp_dir.join("WGScannerActive.conf");
    let res = tokio::task::spawn_blocking(move || {
        let r = disconnect_wireguard_tunnel("WGScannerActive");
        let _ = std::fs::remove_file(&active_path);
        r
    })
    .await
    .map_err(|e| e.to_string())?;
    res
}

#[tauri::command]
async fn cmd_get_telemetry() -> Option<TunnelTelemetry> {
    tokio::task::spawn_blocking(|| get_tunnel_telemetry("WGScannerActive"))
        .await
        .ok()
        .flatten()
}

#[tauri::command]
fn cmd_toggle_killswitch(
    arm: bool,
    endpoint_ip: String,
    endpoint_port: u16,
    state: State<'_, AppState>,
) -> Result<String, String> {
    if arm {
        let msg = enable_firewall_killswitch(&endpoint_ip, endpoint_port)?;
        state.killswitch_armed.store(true, Ordering::SeqCst);
        Ok(msg)
    } else {
        state.killswitch_armed.store(false, Ordering::SeqCst);
        disable_firewall_killswitch()
    }
}

#[tauri::command]
fn cmd_check_safe_mode(processes_csv: String) -> bool {
    let running = get_running_processes();
    processes_csv
        .split([',', ';'])
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .any(|p| running.contains(&p))
}

#[tauri::command]
fn cmd_build_exports(
    row: Option<ScanRow>,
    rows: Vec<ScanRow>,
    settings: AppSettings,
    use_warp_multihop: bool,
    state: State<'_, AppState>,
) -> HashMap<String, String> {
    let loaded = state.loaded.lock().unwrap().clone();
    let privk = loaded.default_priv.unwrap_or_else(|| settings.warp_privkey.clone());
    let pool = if settings.diverse_failover {
        select_diverse_failover(&rows, 10)
    } else {
        rows.iter().take(10).cloned().collect()
    };
    let active_row = row.or_else(|| pool.first().cloned());
    let mut out = HashMap::new();
    if let Some(ref r) = active_row {
        out.insert("conf".into(), build_wireguard_conf(loaded.template_conf.as_deref(), &privk, r, &settings, false));
        out.insert("conf_qr".into(), build_wireguard_conf(loaded.template_conf.as_deref(), &privk, r, &settings, true));
        out.insert("uri".into(), build_wireguard_uri(&privk, r, &settings));
        out.insert("router".into(), generate_router_scripts(r, &settings));
        out.insert("xray".into(), build_xray_wg_json(&privk, r, &settings));
        out.insert("wow".into(), build_warp_in_warp_singbox(&r.ip, r.port, &settings, &privk));
        if let Ok(amz) = build_amnezia_vpn_uri(loaded.template_conf.as_deref(), &privk, r, &settings) {
            out.insert("amnezia".into(), amz);
        }
    }
    if !pool.is_empty() {
        out.insert("failover".into(), generate_mikrotik_failover_script(&pool, &settings));
        out.insert("singbox".into(), build_singbox_failover_json(&privk, &pool, &settings, use_warp_multihop));
        out.insert("mihomo".into(), build_clash_mihomo_yaml(&privk, &pool, &settings, use_warp_multihop));
        out.insert("hiddify".into(), build_hiddify_profile_json(&privk, &pool, &settings));
        out.insert("nekobox".into(), build_nekobox_v2rayng_links(&privk, &pool, &settings));
    }
    out
}

#[tauri::command]
fn cmd_make_qr_matrix(payload: String) -> Result<Vec<Vec<bool>>, String> {
    make_qr_matrix(&payload)
}

#[tauri::command]
fn cmd_save_text_dialog(default_name: String, content: String, state: State<'_, AppState>) -> Result<String, String> {
    let Some(path) = rfd::FileDialog::new()
        .set_directory(&state.export_dir)
        .set_file_name(&default_name)
        .save_file()
    else {
        return Err("Cancelled".into());
    };
    std::fs::write(&path, content).map_err(|e| e.to_string())?;
    Ok(format!("Saved: {}", path.file_name().unwrap_or_default().to_string_lossy()))
}

#[tauri::command]
fn cmd_save_png_base64(default_name: String, b64_png: String, state: State<'_, AppState>) -> Result<String, String> {
    use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
    let clean = b64_png.split(',').next_back().unwrap_or(&b64_png);
    let raw = B64.decode(clean).map_err(|e| e.to_string())?;
    let Some(path) = rfd::FileDialog::new()
        .set_directory(&state.export_dir)
        .set_file_name(&default_name)
        .add_filter("PNG Image", &["png"])
        .save_file()
    else {
        return Err("Cancelled".into());
    };
    std::fs::write(&path, raw).map_err(|e| e.to_string())?;
    Ok(format!("Saved PNG: {}", path.file_name().unwrap_or_default().to_string_lossy()))
}

#[tauri::command]
fn cmd_export_pack(
    kind: String,
    rows: Vec<ScanRow>,
    settings: AppSettings,
    use_warp_multihop: bool,
    state: State<'_, AppState>,
) -> Result<String, String> {
    if rows.is_empty() {
        return Err("No scan results to export.".into());
    }
    let loaded = state.loaded.lock().unwrap_or_else(|e| e.into_inner()).clone();
    let privk = loaded.default_priv.unwrap_or_else(|| settings.warp_privkey.clone());
    let (def_name, ext) = match kind.as_str() {
        "top5" => ("wg_top5_pack.zip", "zip"),
        "bpc" => ("wg_best_per_country.zip", "zip"),
        "bundle" => ("wg_complete_bundle.zip", "zip"),
        "csv" => ("wg_scan_results.csv", "csv"),
        _ => ("wg_scan_results.json", "json"),
    };
    let Some(path) = rfd::FileDialog::new()
        .set_directory(&state.export_dir)
        .set_file_name(def_name)
        .add_filter(ext.to_uppercase(), &[ext])
        .save_file()
    else {
        return Err("Cancelled".into());
    };
    let cnt = match kind.as_str() {
        "top5" => {
            let pool = if settings.diverse_failover { select_diverse_failover(&rows, 5) } else { rows.iter().take(5).cloned().collect() };
            create_configs_zip(&path, &pool, loaded.template_conf.as_deref(), &privk, &settings)?
        }
        "bpc" => {
            let picked = select_best_per_country(&rows);
            create_configs_zip(&path, &picked, loaded.template_conf.as_deref(), &privk, &settings)?
        }
        "bundle" => create_complete_bundle_zip(&path, &rows, loaded.template_conf.as_deref(), &privk, &settings, use_warp_multihop)?,
        "csv" => export_rows_csv(&rows, &path)?,
        _ => {
            let j = serde_json::to_string_pretty(&rows).map_err(|e| e.to_string())?;
            std::fs::write(&path, j).map_err(|e| e.to_string())?;
            rows.len()
        }
    };
    Ok(format!("Exported {cnt} items -> {}", path.file_name().unwrap_or_default().to_string_lossy()))
}

#[tauri::command]
async fn cmd_wifi_share_zip(
    rows: Vec<ScanRow>,
    settings: AppSettings,
    state: State<'_, AppState>,
) -> Result<(String, Vec<Vec<bool>>), String> {
    let loaded = state.loaded.lock().unwrap().clone();
    let privk = loaded.default_priv.unwrap_or_else(|| settings.warp_privkey.clone());
    let pool = select_best_per_country(&rows).into_iter().take(12).collect::<Vec<_>>();
    let zip_path = state.temp_dir.join("wg_wifi_share_pack.zip");
    create_configs_zip(&zip_path, &pool, loaded.template_conf.as_deref(), &privk, &settings)?;
    let bytes = std::fs::read(&zip_path).map_err(|e| e.to_string())?;
    let _ = std::fs::remove_file(&zip_path);
    let url = start_wifi_quick_share(bytes, "wg_wifi_share_pack.zip".into()).await?;
    let qr = make_qr_matrix(&url)?;
    Ok((url, qr))
}

#[tauri::command]
async fn cmd_push_mikrotik(row: ScanRow, settings: AppSettings) -> Result<String, String> {
    push_to_mikrotik_router(&row, &settings).await
}

#[tauri::command]
async fn cmd_rollback_mikrotik() -> Result<String, String> {
    rollback_mikrotik_router().await
}

#[tauri::command]
fn cmd_compute_diff(a: String, b: String, label_a: String, label_b: String) -> String {
    compute_conf_diff(&a, &b, &label_a, &label_b)
}

#[tauri::command]
fn cmd_keygen() -> KeypairResult {
    generate_wg_keypair()
}

#[tauri::command]
fn cmd_derive_pubkey(privkey: String) -> Result<String, String> {
    derive_pubkey_from_priv(&privkey)
}

#[tauri::command]
fn cmd_analyze_awg_stealth(enabled: bool, params: AwgParams) -> AwgStealthReport {
    analyze_awg_stealth(&AwgConfig::from_params(enabled, &params))
}

#[tauri::command]
fn cmd_randomize_awg() -> AwgParams {
    generate_valid_awg_params(None)
}

#[tauri::command]
fn cmd_validate_configs(state: State<'_, AppState>) -> ConfigHealthReport {
    let loaded = state.loaded.lock().unwrap();
    validate_configs_health(&loaded.servers, loaded.default_priv.as_deref())
}

#[tauri::command]
async fn cmd_audit_account_keys(settings: AppSettings, state: State<'_, AppState>) -> Result<Vec<KeyAuditRow>, String> {
    let loaded = state.loaded.lock().unwrap().clone();
    let privk = loaded.default_priv.ok_or_else(|| "Load configs first.".to_string())?;
    let awg = AwgConfig::from_params(settings.awg_enabled, &settings.awg_params);
    Ok(audit_account_keys(&privk, &loaded.servers, &settings.ports, &awg).await)
}

#[tauri::command]
async fn cmd_run_awg_tuner(settings: AppSettings, state: State<'_, AppState>) -> Result<Vec<AwgTunerResult>, String> {
    let loaded = state.loaded.lock().unwrap().clone();
    let privk = loaded.default_priv.ok_or_else(|| "Load configs first.".to_string())?;
    Ok(run_awg_auto_tuner(&privk, &loaded.servers, &settings).await)
}

#[tauri::command]
async fn cmd_register_warp() -> Result<WarpRegistration, String> {
    register_cloudflare_warp().await
}

#[tauri::command]
async fn cmd_detect_isp() -> IspInfo {
    auto_detect_isp().await
}

#[tauri::command]
async fn cmd_check_dual_stack() -> (bool, String) {
    check_dual_stack().await
}

#[tauri::command]
async fn cmd_run_dpi(
    settings: AppSettings,
    state: State<'_, AppState>,
) -> Result<DpiReport, String> {
    let loaded = state.loaded.lock().unwrap().clone();
    Ok(run_dpi_analyzer(loaded.default_priv.as_deref(), &loaded.servers, &settings.ports).await)
}

#[tauri::command]
async fn cmd_detect_mtu() -> (u16, String) {
    tokio::task::spawn_blocking(detect_optimal_mtu).await.unwrap_or((1280, "Fallback MTU=1280".into()))
}

#[tauri::command]
async fn cmd_run_speed_curve(app: AppHandle) -> SpeedCurveResult {
    let app_c = app.clone();
    run_speed_curve_test(10, move |sec, mbps| {
        let _ = app_c.emit("speed-tick", serde_json::json!({"sec": sec, "mbps": mbps}));
    })
    .await
}

#[tauri::command]
async fn cmd_full_speed_probe() -> FullSpeedProbe {
    quick_full_speed_probe().await
}

#[tauri::command]
async fn cmd_readiness_matrix() -> Vec<ReadinessItem> {
    run_readiness_matrix().await
}

#[tauri::command]
async fn cmd_policing_probe() -> Vec<PolicingRow> {
    tokio::task::spawn_blocking(|| run_packet_policing_probe("1.1.1.1"))
        .await
        .unwrap_or_default()
}

#[tauri::command]
async fn cmd_tls_mtu_sanity() -> (bool, String) {
    check_tls_mtu_sanity().await
}

#[tauri::command]
async fn cmd_cf_colo() -> ColoInfo {
    check_cloudflare_colo().await
}

#[tauri::command]
async fn cmd_ipv6_leak() -> (String, String) {
    check_ipv6_leak().await
}

#[tauri::command]
fn cmd_flush_dns() -> Result<String, String> {
    flush_windows_dns_cache()
}

#[tauri::command]
async fn cmd_bufferbloat() -> BufferbloatResult {
    run_bufferbloat_test().await
}

#[tauri::command]
async fn cmd_bench_encrypted_dns() -> Vec<EncryptedDnsRow> {
    benchmark_encrypted_dns().await
}

#[tauri::command]
async fn cmd_bench_anti_sanction_dns() -> Vec<AntiSanctionDnsRow> {
    benchmark_anti_sanction_dns().await
}

#[tauri::command]
fn cmd_apply_windows_dns(primary: String, secondary: String) -> Result<String, String> {
    set_windows_adapter_dns(&primary, &secondary)
}

#[tauri::command]
fn cmd_restore_windows_dhcp() -> Result<String, String> {
    restore_windows_adapter_dhcp()
}

#[tauri::command]
async fn cmd_game_route_profiler(preset: String) -> Vec<GameRouteRow> {
    run_game_route_profiler(&preset).await
}

#[tauri::command]
async fn cmd_trace_route(ip: String) -> Vec<TraceHop> {
    tokio::task::spawn_blocking(move || trace_route_hops(&ip))
        .await
        .unwrap_or_default()
}

#[tauri::command]
async fn cmd_geoip_batch(ips: Vec<String>) -> HashMap<String, GeoIpInfo> {
    batch_lookup_geoip(&ips).await
}

#[tauri::command]
fn cmd_resolve_domains(domains: String) -> (Vec<String>, Vec<String>) {
    resolve_domains_to_cidrs(&domains)
}

#[tauri::command]
async fn cmd_verify_top5(
    rows: Vec<ScanRow>,
    settings: AppSettings,
    state: State<'_, AppState>,
) -> Result<Vec<BurstVerifyRow>, String> {
    let loaded = state.loaded.lock().unwrap().clone();
    let privk = loaded.default_priv.ok_or_else(|| "Load configs first.".to_string())?;
    let awg = AwgConfig::from_params(settings.awg_enabled, &settings.awg_params);
    let mut out = Vec::new();
    for r in rows.iter().take(5) {
        out.push(deep_verify_burst(&privk, r, &awg).await);
    }
    Ok(out)
}

#[tauri::command]
async fn cmd_probe_duel_round(
    rows: Vec<ScanRow>,
    settings: AppSettings,
    state: State<'_, AppState>,
) -> Result<Vec<(Option<f64>, String)>, String> {
    let loaded = state.loaded.lock().unwrap().clone();
    let privk = loaded.default_priv.unwrap_or_else(|| settings.warp_privkey.clone());
    let awg = AwgConfig::from_params(settings.awg_enabled, &settings.awg_params);
    let mut handles = Vec::new();
    for r in rows.into_iter().take(3) {
        let pk = privk.clone();
        let awg_c = awg.clone();
        handles.push(tokio::spawn(async move {
            probe_single_handshake(&pk, &r.server, r.port, 1.0, &awg_c).await
        }));
    }
    let mut out = Vec::new();
    for h in handles {
        out.push(h.await.unwrap_or((None, "ERROR".into())));
    }
    Ok(out)
}

#[tauri::command]
fn cmd_get_history(state: State<'_, AppState>) -> (Vec<HistoryEntry>, String) {
    let hist = load_history(&state.data_dir);
    let adv = compute_isp_advisor(&hist);
    (hist, adv)
}

#[tauri::command]
fn cmd_clear_history(state: State<'_, AppState>) {
    clear_history(&state.data_dir);
}

#[tauri::command]
fn cmd_export_vault(password: String, state: State<'_, AppState>) -> Result<String, String> {
    let Some(path) = rfd::FileDialog::new()
        .set_directory(&state.export_dir)
        .set_file_name("wg_scanner_backup.wgvault")
        .add_filter("WG Vault", &["wgvault"])
        .save_file()
    else {
        return Err("Cancelled".into());
    };
    export_encrypted_vault(&state.data_dir, &password, &path)?;
    Ok(format!("Encrypted vault saved: {}", path.file_name().unwrap_or_default().to_string_lossy()))
}

#[tauri::command]
fn cmd_import_vault(password: String, state: State<'_, AppState>) -> Result<AppSettings, String> {
    let Some(path) = rfd::FileDialog::new()
        .set_directory(&state.export_dir)
        .add_filter("WG Vault", &["wgvault"])
        .pick_file()
    else {
        return Err("Cancelled".into());
    };
    import_encrypted_vault(&state.data_dir, &password, &path)?;
    Ok(load_settings(&state.data_dir))
}

#[tauri::command]
async fn cmd_check_update() -> Result<UpdateInfo, String> {
    check_github_update().await
}

#[tauri::command]
async fn cmd_apply_update(
    download_url: String,
    sha256_url: String,
    asset_name: String,
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<String, String> {
    let msg = download_and_apply_update(&download_url, &sha256_url, &asset_name, &state.temp_dir).await?;
    let app_c = app.clone();
    tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_millis(600)).await;
        app_c.exit(0);
    });
    Ok(msg)
}

#[tauri::command]
fn cmd_build_telegram_summary(isp_name: String, lang: String, state: State<'_, AppState>) -> Result<String, String> {
    let scan = state
        .last_scan
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
        .ok_or_else(|| "Run a scan first to generate a Telegram summary.".to_string())?;
    Ok(build_telegram_summary(&scan, &isp_name, &lang))
}

#[tauri::command]
fn cmd_export_clean_alive(
    rows: Vec<ScanRow>,
    settings: AppSettings,
    state: State<'_, AppState>,
) -> Result<String, String> {
    let loaded = state.loaded.lock().unwrap_or_else(|e| e.into_inner()).clone();
    let privk = loaded.default_priv.unwrap_or_else(|| settings.warp_privkey.clone());
    let Some(path) = rfd::FileDialog::new()
        .set_directory(&state.export_dir)
        .set_file_name("wg_alive_clean_pack.zip")
        .add_filter("ZIP Archive", &["zip"])
        .save_file()
    else {
        return Err("Cancelled".into());
    };
    let (alive, dead) = export_clean_alive_zip(
        &path,
        &rows,
        loaded.servers.len(),
        loaded.template_conf.as_deref(),
        &privk,
        &settings,
    )?;
    Ok(format!(
        "Cleaned! Exported {alive} alive configs ({dead} dead filtered out) -> {}",
        path.file_name().unwrap_or_default().to_string_lossy()
    ))
}

#[tauri::command]
fn cmd_move_dead_configs(
    folder_path: String,
    alive_ips: Vec<String>,
) -> Result<String, String> {
    let set: std::collections::HashSet<String> = alive_ips.into_iter().collect();
    let (moved, dead_dir) = move_dead_configs_in_folder(&folder_path, &set)?;
    if moved == 0 {
        Ok("No dead .conf files found to move in this folder.".into())
    } else {
        Ok(format!("Moved {moved} dead .conf file(s) -> {dead_dir}"))
    }
}

#[tauri::command]
fn cmd_inject_clean_ip(
    clean_ip: String,
    clean_port: u16,
    settings: AppSettings,
    state: State<'_, AppState>,
) -> Result<String, String> {
    let loaded = state.loaded.lock().unwrap_or_else(|e| e.into_inner()).clone();
    let privk = loaded.default_priv.unwrap_or_else(|| settings.warp_privkey.clone());
    let Some(path) = rfd::FileDialog::new()
        .set_directory(&state.export_dir)
        .set_file_name(format!("wg_injected_{clean_ip}_p{clean_port}.zip").replace(':', "_"))
        .add_filter("ZIP Archive", &["zip"])
        .save_file()
    else {
        return Err("Cancelled".into());
    };
    let cnt = inject_clean_ip_zip(
        &path,
        &loaded.servers,
        &privk,
        loaded.template_conf.as_deref(),
        &clean_ip,
        clean_port,
        &settings,
    )?;
    Ok(format!(
        "Injected {clean_ip}:{clean_port} into {cnt} config(s) -> {}",
        path.file_name().unwrap_or_default().to_string_lossy()
    ))
}

#[tauri::command]
async fn cmd_refresh_subscriptions(
    subs: Vec<SubscriptionEntry>,
    state: State<'_, AppState>,
) -> Result<LoadedInputs, String> {
    let res = fetch_all_subscriptions(&subs).await;
    if res.servers.is_empty() {
        return Err("No valid WireGuard servers returned from enabled subscriptions.".into());
    }
    *state.loaded.lock().unwrap_or_else(|e| e.into_inner()) = res.clone();
    Ok(res)
}

#[derive(Serialize)]
struct WindowsIntegrationState {
    sendto: bool,
    conf_assoc: bool,
}

#[tauri::command]
fn cmd_get_windows_integration() -> WindowsIntegrationState {
    WindowsIntegrationState {
        sendto: is_sendto_registered(),
        conf_assoc: is_conf_associated(),
    }
}

#[tauri::command]
fn cmd_toggle_sendto(enable: bool) -> Result<String, String> {
    register_windows_sendto(enable)
}

#[tauri::command]
fn cmd_toggle_conf_assoc(enable: bool) -> Result<String, String> {
    register_conf_association(enable)
}

#[tauri::command]
fn cmd_take_pending_open_paths(state: State<'_, AppState>) -> Vec<String> {
    let mut g = state.pending_open_paths.lock().unwrap_or_else(|e| e.into_inner());
    std::mem::take(&mut *g)
}

#[tauri::command]
fn cmd_get_server_history(ip: String, name: String, state: State<'_, AppState>) -> ServerHistoryReport {
    let hist = load_history(&state.data_dir);
    compute_server_history(&hist, &ip, &name)
}

#[tauri::command]
fn cmd_get_consistent_ips(state: State<'_, AppState>) -> Vec<String> {
    let hist = load_history(&state.data_dir);
    compute_consistent_ips(&hist)
}

#[tauri::command]
fn cmd_get_isp_matrix(state: State<'_, AppState>) -> IspComparisonMatrix {
    let hist = load_history(&state.data_dir);
    compute_isp_comparison_matrix(&hist)
}

#[tauri::command]
fn cmd_send_notification(title: String, body: String) {
    send_windows_notification(&title, &body);
}

#[tauri::command]
fn cmd_get_connected_row(state: State<'_, AppState>) -> Option<ScanRow> {
    state.connected_row.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

#[tauri::command]
fn cmd_show_main_window(app: AppHandle) {
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.show();
        let _ = w.unminimize();
        let _ = w.set_focus();
    }
}

#[tauri::command]
fn cmd_toggle_mini_widget(app: AppHandle) -> Result<bool, String> {
    if let Some(w) = app.get_webview_window("mini") {
        let _ = w.close();
        return Ok(false);
    }
    tauri::WebviewWindowBuilder::new(&app, "mini", tauri::WebviewUrl::App("mini.html".into()))
        .title("WG Scanner Mini")
        .inner_size(330.0, 118.0)
        .resizable(false)
        .decorations(false)
        .always_on_top(true)
        .skip_taskbar(true)
        .build()
        .map_err(|e| format!("Mini widget error: {e}"))?;
    Ok(true)
}

#[tauri::command]
async fn cmd_benchmark_top3_tunnels(
    rows: Vec<ScanRow>,
    settings: AppSettings,
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<Vec<TunnelBenchRow>, String> {
    if !is_windows_admin() {
        return Err("Real In-Tunnel Benchmark requires Administrator privileges (click Elevate Admin).".into());
    }
    if find_wireguard_exe().0.is_none() {
        return Err("WireGuard for Windows not found at C:\\Program Files\\WireGuard\\wireguard.exe".into());
    }
    let loaded = state.loaded.lock().unwrap_or_else(|e| e.into_inner()).clone();
    let candidates: Vec<ScanRow> = rows
        .into_iter()
        .filter(|r| !r.blacklisted && r.crypto_status != "SPOOFED")
        .take(3)
        .collect();
    if candidates.is_empty() {
        return Err("No valid servers to benchmark.".into());
    }

    let mut results = Vec::new();
    let total = candidates.len();
    for (idx, row) in candidates.iter().enumerate() {
        let _ = app.emit(
            "tunnel-bench-progress",
            serde_json::json!({
                "idx": idx + 1, "total": total,
                "msg": format!("[{}/{}] Connecting to {} (wg:{})...", idx + 1, total, row.name, row.port)
            }),
        );
        let privk = row
            .server
            .privkey
            .clone()
            .or_else(|| loaded.default_priv.clone())
            .unwrap_or_else(|| settings.warp_privkey.clone());
        if privk.is_empty() {
            results.push(TunnelBenchRow {
                id: row.id.clone(), name: row.name.clone(), ip: row.ip.clone(), port: row.port,
                handshake_ok: false, dl_mbps: 0.0, ul_mbps: 0.0, colo: "-".into(), exit_ip: "-".into(),
                note: "Missing PrivateKey".into(),
            });
            continue;
        }
        let conf = build_wireguard_conf(loaded.template_conf.as_deref(), &privk, row, &settings, false);
        let active_path = state.temp_dir.join("WGScannerActive.conf");
        if std::fs::write(&active_path, conf).is_err() {
            continue;
        }
        let allow_hs = settings.hot_swap_enabled && !settings.awg_enabled;
        let has_psk = row.server.psk.as_ref().map(|s| !s.is_empty()).unwrap_or(false);
        let pk = row.server.pubkey.clone();
        let rip = row.ip.clone();
        let rport = row.port;
        let conn = tokio::task::spawn_blocking(move || {
            connect_wireguard_tunnel(&active_path, "WGScannerActive", allow_hs, Some(&pk), Some(&rip), Some(rport), has_psk)
        })
        .await
        .map_err(|e| e.to_string())?;

        if let Err(e) = conn {
            results.push(TunnelBenchRow {
                id: row.id.clone(), name: row.name.clone(), ip: row.ip.clone(), port: row.port,
                handshake_ok: false, dl_mbps: 0.0, ul_mbps: 0.0, colo: "-".into(), exit_ip: "-".into(),
                note: e,
            });
            continue;
        }

        // Wait up to 9s for real WireGuard tunnel handshake
        let mut hs_ok = false;
        for _ in 0..9 {
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            let tele = tokio::task::spawn_blocking(|| get_tunnel_telemetry("WGScannerActive"))
                .await
                .ok()
                .flatten();
            if let Some(t) = tele {
                if t.hs_age_s >= 0 && t.hs_age_s <= 20 {
                    hs_ok = true;
                    break;
                }
            }
        }
        if !hs_ok {
            results.push(TunnelBenchRow {
                id: row.id.clone(), name: row.name.clone(), ip: row.ip.clone(), port: row.port,
                handshake_ok: false, dl_mbps: 0.0, ul_mbps: 0.0, colo: "-".into(), exit_ip: "-".into(),
                note: "Handshake timeout inside tunnel".into(),
            });
            continue;
        }

        let _ = app.emit(
            "tunnel-bench-progress",
            serde_json::json!({
                "idx": idx + 1, "total": total,
                "msg": format!("[{}/{}] Handshake OK! Running live Download/Upload speed test...", idx + 1, total)
            }),
        );
        let probe = quick_full_speed_probe().await;
        results.push(TunnelBenchRow {
            id: row.id.clone(), name: row.name.clone(), ip: row.ip.clone(), port: row.port,
            handshake_ok: true, dl_mbps: probe.dl_mbps, ul_mbps: probe.ul_mbps,
            colo: probe.colo, exit_ip: probe.ip,
            note: if probe.dl_mbps > 0.0 { "OK ✓".into() } else { "Zero throughput".into() },
        });
    }

    let ranked = rank_tunnel_benchmarks(results);
    // Keep user connected to the fastest real-throughput winner if one succeeded
    if let Some(win) = ranked.first() {
        if win.handshake_ok {
            if let Some(win_row) = candidates.iter().find(|c| c.id == win.id) {
                let privk = win_row.server.privkey.clone().or(loaded.default_priv).unwrap_or_else(|| settings.warp_privkey.clone());
                let conf = build_wireguard_conf(loaded.template_conf.as_deref(), &privk, win_row, &settings, false);
                let active_path = state.temp_dir.join("WGScannerActive.conf");
                let _ = std::fs::write(&active_path, conf);
                let allow_hs = settings.hot_swap_enabled && !settings.awg_enabled;
                let has_psk = win_row.server.psk.as_ref().map(|s| !s.is_empty()).unwrap_or(false);
                let pk = win_row.server.pubkey.clone();
                let rip = win_row.ip.clone();
                let rport = win_row.port;
                let _ = tokio::task::spawn_blocking(move || {
                    connect_wireguard_tunnel(&active_path, "WGScannerActive", allow_hs, Some(&pk), Some(&rip), Some(rport), has_psk)
                }).await;
                *state.connected_row.lock().unwrap_or_else(|e| e.into_inner()) = Some(win_row.clone());
            }
        }
    }
    Ok(ranked)
}

fn collect_startup_file_args() -> Vec<String> {
    std::env::args()
        .skip(1)
        .filter(|a| !a.starts_with('-'))
        .filter(|a| std::path::Path::new(a).exists())
        .collect()
}

fn spawn_single_instance_listener(temp_dir: PathBuf, app: AppHandle) {
    use rand::Rng;
    use std::io::Read;
    use std::net::TcpListener;

    let Ok(listener) = TcpListener::bind("127.0.0.1:0") else {
        return;
    };
    let Ok(addr) = listener.local_addr() else {
        return;
    };
    let mut tok = [0u8; 16];
    rand::thread_rng().fill(&mut tok);
    let token = hex::encode(tok);
    let info = SingleInstanceInfo {
        pid: std::process::id(),
        port: addr.port(),
        token: token.clone(),
    };
    if let Ok(json) = serde_json::to_string(&info) {
        let _ = std::fs::write(temp_dir.join("instance.json"), json);
    }

    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let s = stream;
            let _ = s.set_read_timeout(Some(std::time::Duration::from_secs(2)));
            let mut buf = Vec::new();
            if s.take(65536).read_to_end(&mut buf).is_ok() {
                if let Ok(msg) = serde_json::from_slice::<SingleInstanceMsg>(&buf) {
                    if msg.token == token {
                        if let Some(w) = app.get_webview_window("main") {
                            let _ = w.show();
                            let _ = w.unminimize();
                            let _ = w.set_focus();
                        }
                        if !msg.paths.is_empty() {
                            let _ = app.emit("external-open-files", msg.paths);
                        }
                    }
                }
            }
        }
    });
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let temp_dir = get_temp_dir();
    let initial_paths = collect_startup_file_args();
    // Single-Instance guard: if already running, forward double-clicked / Send-To files and focus existing window!
    if try_forward_to_running_instance(&temp_dir, &initial_paths) {
        return;
    }

    let data_dir = get_data_dir();
    let boot_settings = load_settings(&data_dir);
    let hotkey_enabled = Arc::new(AtomicBool::new(boot_settings.global_hotkey_enabled));
    let state = AppState {
        data_dir,
        export_dir: get_exe_dir(),
        temp_dir: temp_dir.clone(),
        cancel_flag: Arc::new(AtomicBool::new(false)),
        pause_flag: Arc::new(AtomicBool::new(false)),
        killswitch_armed: Arc::new(AtomicBool::new(false)),
        is_scanning: Arc::new(AtomicBool::new(false)),
        hotkey_enabled: hotkey_enabled.clone(),
        loaded: Mutex::new(LoadedInputs {
            default_priv: None,
            template_conf: None,
            servers: Vec::new(),
            description: String::new(),
        }),
        last_scan: Mutex::new(None),
        connected_row: Mutex::new(None),
        pending_open_paths: Mutex::new(initial_paths),
    };

    tauri::Builder::default()
        .manage(state)
        .setup(move |app| {
            spawn_single_instance_listener(temp_dir.clone(), app.handle().clone());
            let app_hk = app.handle().clone();
            spawn_global_hotkey_listener(hotkey_enabled.clone(), move || {
                let _ = app_hk.emit("global-hotkey-toggle", ());
            });
            // Honor Windows Startup `--minimized` argument cleanly
            if std::env::args().any(|a| a == "--minimized") {
                if let Some(w) = app.get_webview_window("main") {
                    let _ = w.hide();
                }
            }
            let show_i = MenuItem::with_id(app, "show", "Show WG Scanner Ultimate", true, None::<&str>)?;
            let mini_i = MenuItem::with_id(app, "mini", "Toggle Mini Floating Widget", true, None::<&str>)?;
            let quit_i = MenuItem::with_id(app, "quit", "Exit", true, None::<&str>)?;
            let menu = Menu::with_items(app, &[&show_i, &mini_i, &quit_i])?;
            let mut tray_builder = TrayIconBuilder::new()
                .tooltip(format!("WG Scanner Ultimate v{APP_VERSION} — made with ❤️ by @airezvm"))
                .menu(&menu);
            if let Some(ico) = app.default_window_icon() {
                tray_builder = tray_builder.icon(ico.clone());
            }
            let _tray = tray_builder
                .on_menu_event(|app, ev| match ev.id.as_ref() {
                    "show" => {
                        if let Some(w) = app.get_webview_window("main") {
                            let _ = w.show();
                            let _ = w.unminimize();
                            let _ = w.set_focus();
                        }
                    }
                    "mini" => {
                        let _ = cmd_toggle_mini_widget(app.clone());
                    }
                    "quit" => {
                        let st = app.state::<AppState>();
                        if st.killswitch_armed.swap(false, Ordering::SeqCst) {
                            let _ = disable_firewall_killswitch();
                        }
                        app.exit(0);
                    }
                    _ => {}
                })
                .on_tray_icon_event(|tray, ev| {
                    if let TrayIconEvent::Click {
                        button: MouseButton::Left,
                        button_state: MouseButtonState::Up,
                        ..
                    } = ev
                    {
                        if let Some(w) = tray.app_handle().get_webview_window("main") {
                            let _ = w.show();
                            let _ = w.unminimize();
                            let _ = w.set_focus();
                        }
                    }
                })
                .build(app)?;
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            cmd_get_boot_state,
            cmd_save_settings,
            cmd_open_url,
            cmd_elevate_admin,
            cmd_pick_source,
            cmd_load_source,
            cmd_load_sources,
            cmd_import_clipboard,
            cmd_merge_source,
            cmd_start_scan,
            cmd_stop_scan,
            cmd_toggle_pause_scan,
            cmd_connect_row,
            cmd_disconnect_tunnel,
            cmd_get_telemetry,
            cmd_toggle_killswitch,
            cmd_check_safe_mode,
            cmd_build_exports,
            cmd_make_qr_matrix,
            cmd_save_text_dialog,
            cmd_save_png_base64,
            cmd_export_pack,
            cmd_wifi_share_zip,
            cmd_push_mikrotik,
            cmd_rollback_mikrotik,
            cmd_compute_diff,
            cmd_keygen,
            cmd_derive_pubkey,
            cmd_analyze_awg_stealth,
            cmd_randomize_awg,
            cmd_validate_configs,
            cmd_audit_account_keys,
            cmd_run_awg_tuner,
            cmd_register_warp,
            cmd_detect_isp,
            cmd_check_dual_stack,
            cmd_run_dpi,
            cmd_detect_mtu,
            cmd_run_speed_curve,
            cmd_full_speed_probe,
            cmd_readiness_matrix,
            cmd_policing_probe,
            cmd_tls_mtu_sanity,
            cmd_cf_colo,
            cmd_ipv6_leak,
            cmd_flush_dns,
            cmd_bufferbloat,
            cmd_bench_encrypted_dns,
            cmd_bench_anti_sanction_dns,
            cmd_apply_windows_dns,
            cmd_restore_windows_dhcp,
            cmd_game_route_profiler,
            cmd_trace_route,
            cmd_geoip_batch,
            cmd_resolve_domains,
            cmd_verify_top5,
            cmd_probe_duel_round,
            cmd_get_history,
            cmd_clear_history,
            cmd_export_vault,
            cmd_import_vault,
            cmd_check_update,
            cmd_apply_update,
            cmd_build_telegram_summary,
            cmd_export_clean_alive,
            cmd_move_dead_configs,
            cmd_inject_clean_ip,
            cmd_refresh_subscriptions,
            cmd_get_windows_integration,
            cmd_toggle_sendto,
            cmd_toggle_conf_assoc,
            cmd_take_pending_open_paths,
            cmd_get_server_history,
            cmd_get_consistent_ips,
            cmd_get_isp_matrix,
            cmd_send_notification,
            cmd_get_connected_row,
            cmd_show_main_window,
            cmd_toggle_mini_widget,
            cmd_benchmark_top3_tunnels,
        ])
        .build(tauri::generate_context!())
        .expect("error while building WG Scanner Ultimate")
        .run(|app, event| {
            if let tauri::RunEvent::Exit = event {
                let st = app.state::<AppState>();
                st.cancel_flag.store(true, Ordering::SeqCst);
                if st.killswitch_armed.swap(false, Ordering::SeqCst) {
                    let _ = disable_firewall_killswitch();
                }
                let _ = std::fs::remove_file(st.temp_dir.join("instance.json"));
                let _ = std::fs::remove_file(st.temp_dir.join("wg_wifi_share_pack.zip"));
                if st.connected_row.lock().unwrap_or_else(|e| e.into_inner()).is_none() {
                    let _ = std::fs::remove_file(st.temp_dir.join("WGScannerActive.conf"));
                }
            }
        });
}
