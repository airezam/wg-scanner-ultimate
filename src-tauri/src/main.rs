#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    if let Some(code) = wg_scanner_ultimate_lib::cli::maybe_run_cli() {
        std::process::exit(code);
    }
    wg_scanner_ultimate_lib::run();
}
