fn main() {
    let mut win = tauri_build::WindowsAttributes::new();
    win = win.window_icon_path("icons/icon.ico");
    tauri_build::try_build(tauri_build::Attributes::new().windows_attributes(win))
        .expect("failed to run tauri-build");
}
