use std::path::Path;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

use crate::constants::{APP_NAME, APP_VERSION, CREATOR_TAGLINE};
use crate::exporters::{create_configs_zip, export_rows_csv};
use crate::importer::{filter_servers_by_country, load_inputs_from_path};
use crate::scanner::run_scan_engine;
use crate::storage::{get_data_dir, load_history, load_settings, parse_ports_str};

#[cfg(windows)]
fn attach_parent_console() {
    unsafe {
        use windows_sys::Win32::System::Console::{AttachConsole, ATTACH_PARENT_PROCESS};
        let _ = AttachConsole(ATTACH_PARENT_PROCESS);
    }
}

#[cfg(not(windows))]
fn attach_parent_console() {}

/// Checks if the process was invoked in headless CLI mode (`--scan`, `--help`, `--version`).
/// Returns `Some(exit_code)` if CLI handled execution, or `None` to continue launching the GUI.
pub fn maybe_run_cli() -> Option<i32> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        return None;
    }

    let mut scan_path: Option<String> = None;
    let mut export_path: Option<String> = None;
    let mut ports_override: Option<String> = None;
    let mut country_override: Option<String> = None;
    let mut json_out = false;
    let mut show_help = false;
    let mut show_ver = false;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--help" | "-h" => show_help = true,
            "--version" | "-v" => show_ver = true,
            "--json" => json_out = true,
            "--scan" if i + 1 < args.len() => {
                scan_path = Some(args[i + 1].clone());
                i += 1;
            }
            "--export" if i + 1 < args.len() => {
                export_path = Some(args[i + 1].clone());
                i += 1;
            }
            "--ports" if i + 1 < args.len() => {
                ports_override = Some(args[i + 1].clone());
                i += 1;
            }
            "--country" if i + 1 < args.len() => {
                country_override = Some(args[i + 1].clone());
                i += 1;
            }
            _ => {}
        }
        i += 1;
    }

    if !show_help && !show_ver && scan_path.is_none() {
        return None;
    }

    attach_parent_console();

    if show_ver {
        println!("{APP_NAME} v{APP_VERSION} ({CREATOR_TAGLINE})");
        return Some(0);
    }

    if show_help {
        println!(
            "{APP_NAME} v{APP_VERSION} — Headless CLI Mode ({CREATOR_TAGLINE})\n\n\
             USAGE:\n  WGScannerUltimate.exe --scan <folder|file.zip|file.conf|qr.png> [OPTIONS]\n\n\
             OPTIONS:\n  \
               --scan <PATH>       Path to configs folder, .zip, .conf, or QR .png/.jpg\n  \
               --ports <LIST>      Comma/range UDP ports (e.g. 443,51820,51821-51825)\n  \
               --country <FILTER>  Country filter (e.g. DE,NL)\n  \
               --export <FILE>     Save results to .zip (Top 10), .csv, or .json\n  \
               --json              Print full JSON results to stdout\n  \
               --version, -v       Print version\n  \
               --help, -h          Print this help"
        );
        return Some(0);
    }

    let src = scan_path.unwrap();
    let loaded = load_inputs_from_path(&src);
    if loaded.servers.is_empty() {
        eprintln!("Error: no valid WireGuard configs found at '{src}'.");
        return Some(1);
    }
    let data_dir = get_data_dir();
    let mut settings = load_settings(&data_dir);
    let history = load_history(&data_dir);
    if let Some(p) = ports_override {
        settings.ports = parse_ports_str(&p);
    }
    if let Some(c) = country_override {
        settings.country_filter = c;
    }
    let privk = loaded
        .default_priv
        .clone()
        .unwrap_or_else(|| settings.warp_privkey.clone());
    if privk.is_empty() {
        eprintln!("Error: missing PrivateKey in loaded configs.");
        return Some(1);
    }
    let targets = filter_servers_by_country(&loaded.servers, &settings.country_filter);
    if targets.is_empty() {
        eprintln!("Error: 0 servers matched country filter '{}'.", settings.country_filter);
        return Some(1);
    }

    let rt = match tokio::runtime::Runtime::new() {
        Ok(r) => r,
        Err(e) => {
            eprintln!("Runtime error: {e}");
            return Some(1);
        }
    };
    let cancel = Arc::new(AtomicBool::new(false));
    let pause = Arc::new(AtomicBool::new(false));
    if !json_out {
        eprintln!(
            "Scanning {} server(s) across {} port(s)...",
            targets.len(),
            settings.ports.len()
        );
    }
    let res = rt.block_on(run_scan_engine(
        &privk,
        &targets,
        &settings,
        &history,
        cancel,
        pause,
        |_| {},
        |_| {},
    ));

    if let Some(out_s) = export_path {
        let out_p = Path::new(&out_s);
        let ext = out_p
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        let exp_res = if ext == "csv" {
            export_rows_csv(&res.rows, out_p)
        } else if ext == "json" {
            serde_json::to_string_pretty(&res)
                .map_err(|e| e.to_string())
                .and_then(|j| std::fs::write(out_p, j).map_err(|e| e.to_string()))
                .map(|_| res.rows.len())
        } else {
            let top: Vec<_> = res.rows.iter().filter(|r| r.crypto_status != "SPOOFED").take(10).cloned().collect();
            create_configs_zip(out_p, &top, loaded.template_conf.as_deref(), &privk, &settings)
        };
        match exp_res {
            Ok(n) => {
                if !json_out {
                    eprintln!("Exported {n} item(s) -> {out_s}");
                }
            }
            Err(e) => {
                eprintln!("Export error: {e}");
                return Some(1);
            }
        }
    }

    if json_out {
        println!("{}", serde_json::to_string_pretty(&res).unwrap_or_default());
    } else {
        println!(
            "Done in {:.1}s | Replies: {}/{} | Verified: {} | Cookie: {} | Spoofed: {}",
            res.elapsed_s,
            res.answered_combos,
            res.total_combos,
            res.forensics.verified,
            res.forensics.cookie,
            res.forensics.spoofed
        );
        for (idx, r) in res.rows.iter().take(10).enumerate() {
            println!(
                "#{:02} [{}] {:>5.0}ms (P95 {:>4.0}ms) MOS {:.1} | wg:{:<5} | {} | {}",
                idx + 1,
                r.rank_grade,
                r.ping_ms,
                r.p95_ms.max(r.avg_ms),
                r.mos,
                r.port,
                r.crypto_status,
                r.name
            );
        }
    }
    Some(0)
}
