use ipnet::Ipv4Net;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(windows)]
use std::os::windows::process::CommandExt;

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

const KS_RULE_PREFIX: &str = "WGScannerUltimate_KillSwitch";

pub fn run_hidden_cmd(prog: &str, args: &[&str]) -> (i32, String, String) {
    let mut cmd = Command::new(prog);
    cmd.args(args);
    #[cfg(windows)]
    cmd.creation_flags(CREATE_NO_WINDOW);
    match cmd.output() {
        Ok(out) => (
            out.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&out.stdout).into_owned(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        ),
        Err(e) => (-1, String::new(), e.to_string()),
    }
}

pub fn find_wireguard_exe() -> (Option<PathBuf>, Option<PathBuf>) {
    let candidates = [
        r"C:\Program Files\WireGuard\wireguard.exe",
        r"C:\Program Files (x86)\WireGuard\wireguard.exe",
        r"C:\Program Files\AmneziaWG\amneziawg.exe",
    ];
    let mut wg_gui = None;
    let mut wg_cli = None;
    for c in candidates {
        let p = Path::new(c);
        if p.is_file() {
            wg_gui = Some(p.to_path_buf());
            if let Some(dir) = p.parent() {
                for cli in ["wg.exe", "awg.exe"] {
                    let cp = dir.join(cli);
                    if cp.is_file() {
                        wg_cli = Some(cp);
                        break;
                    }
                }
            }
            break;
        }
    }
    if wg_cli.is_none() {
        let (rc, out, _) = run_hidden_cmd("where", &["wg.exe"]);
        if rc == 0 {
            if let Some(first) = out.lines().next() {
                wg_cli = Some(PathBuf::from(first.trim()));
            }
        }
    }
    (wg_gui, wg_cli)
}

#[cfg(windows)]
pub fn is_windows_admin() -> bool {
    unsafe { windows_sys::Win32::UI::Shell::IsUserAnAdmin() != 0 }
}

#[cfg(not(windows))]
pub fn is_windows_admin() -> bool {
    false
}

#[cfg(windows)]
pub fn relaunch_as_admin() -> bool {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::UI::Shell::ShellExecuteW;

    let Ok(exe) = std::env::current_exe() else {
        return false;
    };
    let to_wide = |s: &OsStr| -> Vec<u16> { s.encode_wide().chain(std::iter::once(0)).collect() };
    let verb = to_wide(OsStr::new("runas"));
    let file = to_wide(exe.as_os_str());
    unsafe {
        let r = ShellExecuteW(
            std::ptr::null_mut(),
            verb.as_ptr(),
            file.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            1,
        );
        (r as isize) > 32
    }
}

#[cfg(not(windows))]
pub fn relaunch_as_admin() -> bool {
    false
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TunnelTelemetry {
    pub active: bool,
    pub peer_pubkey: String,
    pub endpoint: String,
    pub allowed_ips: String,
    pub hs_age_s: i64,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
}

pub fn get_tunnel_telemetry(tunnel_name: &str) -> Option<TunnelTelemetry> {
    let (_, wg_cli) = find_wireguard_exe();
    let wg_cli = wg_cli?;
    let (rc, out, _) = run_hidden_cmd(&wg_cli.to_string_lossy(), &["show", tunnel_name, "dump"]);
    if rc != 0 {
        return None;
    }
    let lines: Vec<&str> = out.trim().lines().collect();
    if lines.len() < 2 {
        return None;
    }
    let parts: Vec<&str> = lines[1].split('\t').collect();
    if parts.len() < 7 {
        return None;
    }
    let last_hs = parts[4].parse::<u64>().unwrap_or(0);
    let rx_bytes = parts[5].parse::<u64>().unwrap_or(0);
    let tx_bytes = parts[6].parse::<u64>().unwrap_or(0);
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let hs_age_s = if last_hs > 0 {
        (now as i64 - last_hs as i64).max(0)
    } else {
        -1
    };
    Some(TunnelTelemetry {
        active: true,
        peer_pubkey: parts[0].to_string(),
        endpoint: parts[2].to_string(),
        allowed_ips: parts[3].to_string(),
        hs_age_s,
        rx_bytes,
        tx_bytes,
    })
}

pub fn hot_swap_endpoint(
    new_pubkey: &str,
    new_ip: &str,
    new_port: u16,
    tunnel_name: &str,
) -> Result<String, String> {
    if !is_windows_admin() {
        return Err("Hot-Swap requires Administrator privileges.".into());
    }
    let (_, Some(wg_cli)) = find_wireguard_exe() else {
        return Err("wg.exe not found.".into());
    };
    let Some(tele) = get_tunnel_telemetry(tunnel_name) else {
        return Err("Tunnel is not active.".into());
    };
    let ep = if new_ip.contains(':') {
        format!("[{new_ip}]:{new_port}")
    } else {
        format!("{new_ip}:{new_port}")
    };
    let cli_s = wg_cli.to_string_lossy().into_owned();
    let allowed = if tele.allowed_ips.is_empty() {
        "0.0.0.0/0, ::/0"
    } else {
        tele.allowed_ips.as_str()
    };

    if tele.peer_pubkey == new_pubkey {
        let (rc, out, err) = run_hidden_cmd(
            &cli_s,
            &["set", tunnel_name, "peer", new_pubkey, "endpoint", &ep, "persistent-keepalive", "25"],
        );
        if rc == 0 {
            return Ok(format!("Hot-Swapped endpoint -> {ep} (<100ms, zero disconnect!)"));
        }
        return Err(format!("Hot-Swap failed: {}", if err.is_empty() { out } else { err }));
    }

    let (rc1, _, err1) = run_hidden_cmd(&cli_s, &["set", tunnel_name, "peer", &tele.peer_pubkey, "remove"]);
    if rc1 != 0 {
        return Err(format!("Hot-Swap remove error: {}", err1.trim()));
    }
    let (rc2, out2, err2) = run_hidden_cmd(
        &cli_s,
        &[
            "set",
            tunnel_name,
            "peer",
            new_pubkey,
            "endpoint",
            &ep,
            "allowed-ips",
            allowed,
            "persistent-keepalive",
            "25",
        ],
    );
    if rc2 == 0 {
        Ok(format!("Hot-Swapped peer -> {ep} (<100ms, adapter preserved!)"))
    } else {
        Err(format!("Hot-Swap add error: {}", if err2.is_empty() { out2 } else { err2 }))
    }
}

pub fn connect_wireguard_tunnel(
    conf_path: &Path,
    tunnel_name: &str,
    allow_hot_swap: bool,
    peer_pubkey: Option<&str>,
    peer_ip: Option<&str>,
    peer_port: Option<u16>,
    has_psk: bool,
) -> Result<String, String> {
    let (Some(wg_gui), _) = find_wireguard_exe() else {
        return Err(r"WireGuard for Windows not found at C:\Program Files\WireGuard\wireguard.exe".into());
    };

    if allow_hot_swap && !has_psk && is_windows_admin() {
        if let (Some(pk), Some(ip), Some(port)) = (peer_pubkey, peer_ip, peer_port) {
            if let Ok(msg) = hot_swap_endpoint(pk, ip, port, tunnel_name) {
                return Ok(msg);
            }
        }
    }

    let gui_s = wg_gui.to_string_lossy().into_owned();
    let conf_s = conf_path.to_string_lossy().into_owned();
    if is_windows_admin() {
        let _ = run_hidden_cmd(&gui_s, &["/uninstalltunnelservice", tunnel_name]);
        std::thread::sleep(std::time::Duration::from_millis(350));
        let (rc, out, err) = run_hidden_cmd(&gui_s, &["/installtunnelservice", &conf_s]);
        if rc == 0 {
            return Ok(format!("Connected tunnel '{tunnel_name}'."));
        }
        return Err(format!("WireGuard error: {}", if err.is_empty() { out } else { err }));
    }

    // Single-UAC elevated helper script
    #[cfg(windows)]
    {
        use std::ffi::OsStr;
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::UI::Shell::ShellExecuteW;

        let safe_tname: String = tunnel_name
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
            .collect();
        let safe_tname = if safe_tname.is_empty() { "WGScannerActive".to_string() } else { safe_tname };
        let bat_dir = conf_path.parent().map(|p| p.to_path_buf()).unwrap_or_else(std::env::temp_dir);
        let bat = bat_dir.join(format!("wg_connect_{}.cmd", std::process::id()));
        let script = format!(
            "@echo off\r\n\"{gui_s}\" /uninstalltunnelservice \"{safe_tname}\" >nul 2>&1\r\ntimeout /t 1 /nobreak >nul\r\n\"{gui_s}\" /installtunnelservice \"{conf_s}\"\r\ndel /f /q \"{}\" >nul 2>&1\r\n",
            bat.display()
        );
        std::fs::write(&bat, script).map_err(|e| e.to_string())?;
        let to_wide = |s: &OsStr| -> Vec<u16> { s.encode_wide().chain(std::iter::once(0)).collect() };
        let verb = to_wide(OsStr::new("runas"));
        let cmd = to_wide(OsStr::new("cmd.exe"));
        let params = to_wide(OsStr::new(&format!("/c \"{}\"", bat.display())));
        let r = unsafe {
            ShellExecuteW(
                std::ptr::null_mut(),
                verb.as_ptr(),
                cmd.as_ptr(),
                params.as_ptr(),
                std::ptr::null(),
                0,
            )
        };
        if (r as isize) > 32 {
            Ok(format!("Elevated connection requested for '{tunnel_name}' (Run as Admin for instant Hot-Swap)."))
        } else {
            Err("Admin elevation was cancelled.".into())
        }
    }
    #[cfg(not(windows))]
    Err("Windows only.".into())
}

pub fn disconnect_wireguard_tunnel(tunnel_name: &str) -> Result<String, String> {
    let (Some(wg_gui), _) = find_wireguard_exe() else {
        return Ok("WireGuard not installed.".into());
    };
    let gui_s = wg_gui.to_string_lossy().into_owned();
    if is_windows_admin() {
        let _ = run_hidden_cmd(&gui_s, &["/uninstalltunnelservice", tunnel_name]);
        return Ok(format!("Disconnected '{tunnel_name}'."));
    }
    #[cfg(windows)]
    {
        use std::ffi::OsStr;
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::UI::Shell::ShellExecuteW;

        let to_wide = |s: &OsStr| -> Vec<u16> { s.encode_wide().chain(std::iter::once(0)).collect() };
        let verb = to_wide(OsStr::new("runas"));
        let file = to_wide(wg_gui.as_os_str());
        let params = to_wide(OsStr::new(&format!("/uninstalltunnelservice \"{tunnel_name}\"")));
        unsafe {
            ShellExecuteW(
                std::ptr::null_mut(),
                verb.as_ptr(),
                file.as_ptr(),
                params.as_ptr(),
                std::ptr::null(),
                0,
            );
        }
    }
    Ok(format!("Disconnect requested for '{tunnel_name}'."))
}

pub fn get_running_processes() -> HashSet<String> {
    let (rc, out, _) = run_hidden_cmd("tasklist", &["/FO", "CSV", "/NH"]);
    if rc != 0 {
        return HashSet::new();
    }
    let mut set = HashSet::new();
    for line in out.lines() {
        if let Some(rest) = line.trim().strip_prefix('"') {
            if let Some(end) = rest.find('"') {
                set.insert(rest[..end].to_ascii_lowercase());
            }
        }
    }
    set
}

/// Computes exact IPv4 CIDRs to BLOCK on physical interfaces while EXCLUDING LAN/Loopback AND the WG endpoint IP!
pub fn compute_killswitch_block_cidrs(endpoint_ip: &str) -> String {
    let mut excludes: Vec<Ipv4Net> = [
        "0.0.0.0/8",
        "10.0.0.0/8",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "224.0.0.0/4",
        "240.0.0.0/4",
    ]
    .iter()
    .filter_map(|s| s.parse::<Ipv4Net>().ok())
    .collect();

    if let Ok(IpAddr::V4(v4)) = endpoint_ip.trim().parse::<IpAddr>() {
        if let Ok(ep_net) = Ipv4Net::new(v4, 32) {
            excludes.push(ep_net);
        }
    }
    let res = subtract_ipv4_nets(vec!["0.0.0.0/0".parse().unwrap()], &excludes);
    res.into_iter().map(|n| n.to_string()).collect::<Vec<_>>().join(",")
}

pub fn subtract_ipv4_nets(base: Vec<Ipv4Net>, excludes: &[Ipv4Net]) -> Vec<Ipv4Net> {
    let mut current = base;
    for &ex in excludes {
        let mut next = Vec::new();
        for net in current {
            if net == ex || ex.contains(&net) {
                continue;
            } else if net.contains(&ex) {
                // Split net recursively until ex is isolated
                split_exclude(net, ex, &mut next);
            } else {
                next.push(net);
            }
        }
        current = next;
    }
    Ipv4Net::aggregate(&current)
}

fn split_exclude(net: Ipv4Net, ex: Ipv4Net, out: &mut Vec<Ipv4Net>) {
    if net == ex {
        return;
    }
    if let Ok(subs) = net.subnets(net.prefix_len() + 1) {
        for sub in subs {
            if sub == ex {
                continue;
            } else if sub.contains(&ex) {
                split_exclude(sub, ex, out);
            } else {
                out.push(sub);
            }
        }
    }
}

pub fn enable_firewall_killswitch(endpoint_ip: &str, endpoint_port: u16) -> Result<String, String> {
    if !is_windows_admin() {
        return Err("Kill-Switch requires Administrator privileges (click Elevate Admin).".into());
    }
    let parsed_ip: IpAddr = endpoint_ip
        .trim()
        .parse()
        .map_err(|_| "Connect to a valid server IP first before arming Kill-Switch.".to_string())?;
    let clean_ip = parsed_ip.to_string();
    let _ = disable_firewall_killswitch();
    let block_cidrs = compute_killswitch_block_cidrs(&clean_ip);
    let r1 = format!("name={KS_RULE_PREFIX}_AllowWG");
    let r2 = format!("name={KS_RULE_PREFIX}_AllowLAN");
    let r3 = format!("name={KS_RULE_PREFIX}_BlockLeak");
    let ep_arg = format!("remoteip={clean_ip}");
    let port_arg = format!("remoteport={endpoint_port}");
    let blk_arg = format!("remoteip={block_cidrs}");

    let cmds: Vec<Vec<&str>> = vec![
        vec!["advfirewall", "firewall", "add", "rule", &r1, "dir=out", "action=allow", "protocol=UDP", &ep_arg, &port_arg],
        vec!["advfirewall", "firewall", "add", "rule", &r2, "dir=out", "action=allow", "remoteip=10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,127.0.0.0/8"],
        vec!["advfirewall", "firewall", "add", "rule", &r3, "dir=out", "action=block", "interfacetype=wireless,lan", &blk_arg],
    ];
    for args in cmds {
        let (rc, out, err) = run_hidden_cmd("netsh", &args);
        if rc != 0 {
            let _ = disable_firewall_killswitch();
            return Err(format!("Firewall rule failed: {}", if err.is_empty() { out } else { err }));
        }
    }
    Ok(format!("Firewall Kill-Switch ARMED (only {clean_ip}:{endpoint_port} & LAN allowed outside tunnel)."))
}

pub fn disable_firewall_killswitch() -> Result<String, String> {
    for pfx in [KS_RULE_PREFIX, "WGScannerV5_KillSwitch"] {
        for sfx in ["AllowWG", "AllowLAN", "BlockLeak"] {
            let name = format!("name={pfx}_{sfx}");
            let _ = run_hidden_cmd("netsh", &["advfirewall", "firewall", "delete", "rule", &name]);
        }
    }
    Ok("Firewall Kill-Switch disarmed.".into())
}

pub fn set_windows_startup(enable: bool) -> Result<String, String> {
    let key = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run";
    if enable {
        let exe = std::env::current_exe().map_err(|e| e.to_string())?;
        let val = format!("\"{}\" --minimized", exe.display());
        let (rc, out, err) = run_hidden_cmd("reg", &["add", key, "/v", "WGScannerUltimate", "/t", "REG_SZ", "/d", &val, "/f"]);
        if rc == 0 {
            Ok("Added to Windows Startup.".into())
        } else {
            Err(if err.is_empty() { out } else { err })
        }
    } else {
        let _ = run_hidden_cmd("reg", &["delete", key, "/v", "WGScannerUltimate", "/f"]);
        Ok("Removed from Windows Startup.".into())
    }
}

pub fn sendto_shortcut_path() -> Option<PathBuf> {
    std::env::var("APPDATA")
        .ok()
        .map(|a| PathBuf::from(a).join(r"Microsoft\Windows\SendTo\WG Scanner Ultimate.lnk"))
}

pub fn is_sendto_registered() -> bool {
    sendto_shortcut_path().map(|p| p.is_file()).unwrap_or(false)
}

pub fn register_windows_sendto(enable: bool) -> Result<String, String> {
    let Some(lnk) = sendto_shortcut_path() else {
        return Err("Could not locate Windows SendTo directory.".into());
    };
    if !enable {
        let _ = std::fs::remove_file(&lnk);
        return Ok("Removed 'Send To -> WG Scanner Ultimate'.".into());
    }
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let exe_s = exe.to_string_lossy().replace('\'', "''");
    let lnk_s = lnk.to_string_lossy().replace('\'', "''");
    let ps = format!(
        "$ws = New-Object -ComObject WScript.Shell; $s = $ws.CreateShortcut('{lnk_s}'); $s.TargetPath = '{exe_s}'; $s.IconLocation = '{exe_s},0'; $s.Description = 'Scan WireGuard Configs with WG Scanner Ultimate'; $s.Save()"
    );
    let (rc, out, err) = run_hidden_cmd("powershell", &["-NoProfile", "-WindowStyle", "Hidden", "-Command", &ps]);
    if rc == 0 {
        Ok("Registered Windows 'Right-Click -> Send To -> WG Scanner Ultimate'!".into())
    } else {
        Err(format!("SendTo error: {}", if err.is_empty() { out } else { err }))
    }
}

pub fn is_conf_associated() -> bool {
    let (rc, _, _) = run_hidden_cmd("reg", &["query", r"HKCU\Software\Classes\WGScannerUltimate.Conf\shell\open\command"]);
    rc == 0
}

pub fn register_conf_association(enable: bool) -> Result<String, String> {
    if !enable {
        let _ = run_hidden_cmd("reg", &["delete", r"HKCU\Software\Classes\WGScannerUltimate.Conf", "/f"]);
        let _ = run_hidden_cmd("reg", &["delete", r"HKCU\Software\Classes\.conf\OpenWithProgids", "/v", "WGScannerUltimate.Conf", "/f"]);
        return Ok("Removed .conf 'Open With' association.".into());
    }
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let open_cmd = format!("\"{}\" \"%1\"", exe.display());
    let icon_val = format!("\"{}\",0", exe.display());
    let cmds = [
        vec!["add", r"HKCU\Software\Classes\WGScannerUltimate.Conf", "/ve", "/t", "REG_SZ", "/d", "WireGuard Configuration (WG Scanner Ultimate)", "/f"],
        vec!["add", r"HKCU\Software\Classes\WGScannerUltimate.Conf\DefaultIcon", "/ve", "/t", "REG_SZ", "/d", &icon_val, "/f"],
        vec!["add", r"HKCU\Software\Classes\WGScannerUltimate.Conf\shell\open\command", "/ve", "/t", "REG_SZ", "/d", &open_cmd, "/f"],
        vec!["add", r"HKCU\Software\Classes\.conf\OpenWithProgids", "/v", "WGScannerUltimate.Conf", "/t", "REG_NONE", "/f"],
    ];
    for args in cmds {
        let (rc, out, err) = run_hidden_cmd("reg", &args);
        if rc != 0 {
            return Err(format!("Registry error: {}", if err.is_empty() { out } else { err }));
        }
    }
    Ok("Registered .conf files with WG Scanner Ultimate (Right-Click -> Open With / Double-Click)!".into())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SingleInstanceInfo {
    pub pid: u32,
    pub port: u16,
    pub token: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SingleInstanceMsg {
    pub token: String,
    pub paths: Vec<String>,
}

/// If another WG Scanner Ultimate GUI is already running, forwards file paths to it and returns true.
pub fn try_forward_to_running_instance(temp_dir: &Path, paths: &[String]) -> bool {
    use std::io::Write;
    use std::net::{SocketAddr, TcpStream};
    use std::time::Duration;

    let info_path = temp_dir.join("instance.json");
    let Ok(raw) = std::fs::read_to_string(&info_path) else {
        return false;
    };
    let Ok(info) = serde_json::from_str::<SingleInstanceInfo>(&raw) else {
        return false;
    };
    if info.pid == std::process::id() {
        return false;
    }
    let addr = SocketAddr::from(([127, 0, 0, 1], info.port));
    let Ok(mut stream) = TcpStream::connect_timeout(&addr, Duration::from_millis(250)) else {
        let _ = std::fs::remove_file(&info_path);
        return false;
    };
    let _ = stream.set_write_timeout(Some(Duration::from_millis(500)));
    let payload = SingleInstanceMsg {
        token: info.token,
        paths: paths.to_vec(),
    };
    if let Ok(json) = serde_json::to_vec(&payload) {
        if stream.write_all(&json).is_ok() {
            return true;
        }
    }
    false
}

/// Native Windows Toast notification (zero external crate bloat, safe fallback).
pub fn send_windows_notification(title: &str, body: &str) {
    let esc = |s: &str| {
        s.replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
            .replace('"', "&quot;")
            .replace('\'', "''")
    };
    let t = esc(title);
    let b = esc(body);
    let ps = format!(
        "[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] > $null; \
         [Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime] > $null; \
         $xml = New-Object Windows.Data.Xml.Dom.XmlDocument; \
         $xml.LoadXml('<toast><visual><binding template=\"ToastGeneric\"><text>{t}</text><text>{b}</text></binding></visual></toast>'); \
         $toast = New-Object Windows.UI.Notifications.ToastNotification $xml; \
         [Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier('WG Scanner Ultimate').Show($toast)"
    );
    std::thread::spawn(move || {
        let _ = run_hidden_cmd("powershell", &["-NoProfile", "-WindowStyle", "Hidden", "-Command", &ps]);
    });
}

/// #17 Pure Windows Global Hotkey listener (Ctrl+Alt+W) — works even when minimized to tray or gaming!
#[cfg(windows)]
pub fn spawn_global_hotkey_listener<F>(enabled: std::sync::Arc<std::sync::atomic::AtomicBool>, on_trigger: F)
where
    F: Fn() + Send + 'static,
{
    use std::sync::atomic::Ordering;
    use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
        RegisterHotKey, UnregisterHotKey, MOD_ALT, MOD_CONTROL, MOD_NOREPEAT,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{GetMessageW, MSG, WM_HOTKEY};

    std::thread::spawn(move || unsafe {
        const HOTKEY_ID: i32 = 1;
        const VK_W: u32 = 0x57;
        if RegisterHotKey(
            std::ptr::null_mut(),
            HOTKEY_ID,
            MOD_CONTROL | MOD_ALT | MOD_NOREPEAT,
            VK_W,
        ) == 0
        {
            return;
        }
        let mut msg: MSG = std::mem::zeroed();
        while GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) > 0 {
            if msg.message == WM_HOTKEY && msg.wParam == HOTKEY_ID as usize && enabled.load(Ordering::Relaxed) {
                on_trigger();
            }
        }
        UnregisterHotKey(std::ptr::null_mut(), HOTKEY_ID);
    });
}

#[cfg(not(windows))]
pub fn spawn_global_hotkey_listener<F>(_enabled: std::sync::Arc<std::sync::atomic::AtomicBool>, _on_trigger: F)
where
    F: Fn() + Send + 'static,
{
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn test_killswitch_excludes_endpoint_and_lan() {
        let cidrs: Vec<Ipv4Net> = compute_killswitch_block_cidrs("162.159.192.1")
            .split(',')
            .map(|s| s.parse().unwrap())
            .collect();
        let ep: Ipv4Addr = "162.159.192.1".parse().unwrap();
        let lan: Ipv4Addr = "192.168.1.10".parse().unwrap();
        let pub_ip: Ipv4Addr = "8.8.8.8".parse().unwrap();
        assert!(!cidrs.iter().any(|n| n.contains(&ep)));
        assert!(!cidrs.iter().any(|n| n.contains(&lan)));
        assert!(cidrs.iter().any(|n| n.contains(&pub_ip)));
    }
}
