/* WG Scanner Ultimate v1.3 — Rust Quantum Apex Frontend Controller */
const { invoke } = window.__TAURI__.core;
const { listen } = window.__TAURI__.event;
const { getCurrentWindow } = window.__TAURI__.window;
const appWin = getCurrentWindow();

const I18N = {
  EN: {
    nav_0: "◎  Scanner & Radar", nav_1: "⚡  DPI & Diagnostics", nav_2: "🎮  Gaming & DNS",
    nav_3: "🌐  CIDR, WARP & AWG", nav_4: "📡  Router & Multi-Hop", nav_5: "🗺  World Map & Heatmap",
    nav_6: "⚙  Settings & Vault", lbl_profile: "Profile:", lbl_isp: "ISP:",
    btn_auto_isp: "Auto", btn_wizard: "⚡ Auto-ISP", btn_folder: "Folder", btn_paste: "Paste / URL",
    btn_favs: "3s Favs", btn_pause: "⏸ Pause", btn_resume: "▶ Resume", btn_start: "▶ Start Scan",
    btn_smart_conn: "⚡ Smart",
    btn_stop: "■ Stop Scan", btn_ks_off: "Kill-Switch: OFF", btn_ks_on: "Kill-Switch: ARMED",
    btn_console: "Terminal", btn_next: "Next", btn_disc: "Disconnect", btn_connect: "Connect / Hot-Swap",
    kpi_ping: "BEST PING", kpi_grade: "TOP SERVER", kpi_ports: "WORKING PORTS", kpi_locs: "REACHABLE LOCATIONS",
    drop_title: "DROP FILES TO INSTANTLY SCAN", drop_sub: "Drop 1 or multiple .conf files, .zip packs, folders, or QR screenshots (.png/.jpg) — auto-loads & scans!"
  },
  FA: {
    nav_0: "◎  اسکنر و رادار زنده", nav_1: "⚡  تحلیل DPI و عیب‌یابی", nav_2: "🎮  گیمینگ و DNS تحریم‌شکن",
    nav_3: "🌐  CIDR، وارپ و AWG", nav_4: "📡  روتر، Failover و زنجیره", nav_5: "🗺  نقشه جهانی و هیت‌مپ",
    nav_6: "⚙  تنظیمات و پشتیبان امن", lbl_profile: "پروفایل:", lbl_isp: "اپراتور:",
    btn_auto_isp: "تشخیص", btn_wizard: "⚡ بهینه‌سازی ISP", btn_folder: "پوشه", btn_paste: "چسباندن / لینک",
    btn_favs: "۳ث محبوب‌ها", btn_pause: "⏸ مکث", btn_resume: "▶ ادامه", btn_start: "▶ شروع اسکن",
    btn_smart_conn: "⚡ اتصال هوشمند",
    btn_stop: "■ توقف اسکن", btn_ks_off: "کیل‌سوییچ: خاموش", btn_ks_on: "کیل‌سوییچ: فعال",
    btn_console: "ترمینال", btn_next: "سرور بعدی", btn_disc: "قطع اتصال", btn_connect: "اتصال / سوییچ آنی",
    kpi_ping: "بهترین پینگ", kpi_grade: "برترین سرور", kpi_ports: "پورت‌های باز", kpi_locs: "لوکیشن‌های فعال",
    drop_title: "فایل‌ها را اینجا رها کنید تا بلافاصله اسکن شوند", drop_sub: "پشتیبانی از یک یا چند فایل .conf، بسته .zip، پوشه یا اسکرین‌شات QR (.png/.jpg) — بارگذاری و اسکن خودکار!"
  }
};

const PORT_PACKS = {
  default16: "443,80,53,123,1194,51820,65142,2408,500,4500,1701,2083,4433,8080,8443,5349",
  windscribe: "443,80,53,123,1194,51820,65142",
  mullvad: "51820,51821,51822,443,53,123,1194,2049,2050,4000,4433,4500,5060,8080,8443,48574",
  antidpi: "443,53,123,80,500,4500,1701,2408,3478,5349,4433,2083,2087,2096,8443,51820",
  warp18: "2408,1701,500,4500,854,859,864,878,880,890,891,894,903,908,928,934,939,942",
  warp54: "2408,1701,500,4500,854,859,864,878,880,890,891,894,903,908,928,934,939,942,943,945,946,955,968,987,988,1002,1010,1014,1018,1070,1074,1180,1387,1843,2371,2506,3138,3476,3581,3854,4177,4198,4233,5279,5956,7103,7152,7156,7281,7559,8319,8742,8854,8886",
  disc36: "443,80,53,123,1194,51820,65142,2408,500,4500,1701,2083,2087,2096,4433,5349,8080,8443,854,859,864,878,880,890,903,908,1195,1337,2049,2050,3478,4000,5060,51821,51822,58237",
  deep64: "443,80,53,123,1194,51820,65142,2408,500,4500,1701,2083,2087,2096,4433,5349,8080,8443,854,859,864,878,880,890,891,894,903,908,928,934,939,942,943,945,946,955,968,987,988,1002,1010,1014,1018,1070,1074,1180,1195,1196,1337,1637,1843,2049,2050,2371,2506,3074,3478,4000,5060,10000,48574,51821,51822,58237"
};

const TACTICAL_SCENARIOS = {
  "Fiber / Wi-Fi Fast": { preset: "Daily / Fast", mtu: "1380", rate: 350, fast_skip: true, stealth: false, awg: false, ports: PORT_PACKS.default16 },
  "Mobile 4G/5G (Irancell/MCI)": { preset: "Daily / Fast", mtu: "1280", rate: 160, fast_skip: true, stealth: true, awg: false, ports: PORT_PACKS.antidpi },
  "Heavy DPI (AWG 1.5 QUIC + Stealth)": { preset: "Strict Censorship", mtu: "1280", rate: 90, fast_skip: false, stealth: true, awg: true, ports: PORT_PACKS.antidpi, i1: "<b 0xc30000000108><r 8><b 0x08><r 8><b 0x00><r 48>" },
  "Blackout Survival (36 Ports Slow)": { preset: "Strict Censorship", mtu: "1280", rate: 60, fast_skip: false, stealth: true, awg: true, ports: PORT_PACKS.disc36 },
  "Esports Pro Gaming (P99 + MOS)": { preset: "Gaming", mtu: "1360", rate: 220, fast_skip: true, stealth: false, awg: false, ports: "443,51820,1194,123,53,2408,4433,5349,8443" }
};

function parsePortsInput(text) {
  const out = [];
  const seen = new Set();
  for (const raw of String(text || "").split(/[\s,;]+/)) {
    const t = raw.trim();
    if (!t) continue;
    if (t.includes("-")) {
      const [a, b] = t.split("-").map(x => parseInt(x.trim(), 10));
      if (a >= 1 && a <= 65535 && b >= 1 && b <= 65535) {
        const lo = Math.min(a, b), hi = Math.min(Math.max(a, b), lo + 256);
        for (let p = lo; p <= hi && out.length < 512; p++) {
          if (!seen.has(p)) { seen.add(p); out.push(p); }
        }
      }
    } else {
      const p = parseInt(t, 10);
      if (p >= 1 && p <= 65535 && !seen.has(p)) { seen.add(p); out.push(p); }
    }
    if (out.length >= 512) break;
  }
  return out.length ? out : PORT_PACKS.default16.split(",").map(Number);
}

const WARP_PRESETS = {
  sample: "162.159.192.0/26\n162.159.193.0/26",
  core: "162.159.192.0/24\n162.159.193.0/24\n162.159.195.0/24\n188.114.96.0/24",
  ext: "188.114.96.0/24\n188.114.97.0/24\n188.114.98.0/24\n188.114.99.0/24",
  v6: "2606:4700:d0::a29f:c001/122\n2606:4700:d1::a29f:c001/122\n2606:4700:d0::a29f:c101/122\n2606:4700:d1::a29f:c101/122"
};

const S = {
  boot: null,
  settings: null,
  history: [],
  lastScan: null,
  displayedRows: [],
  selectedIds: new Set(),
  rerank: "Balanced",
  sortCol: null,
  sortAsc: true,
  isScanning: false,
  isPaused: false,
  sniperActive: false,
  sniperTimer: null,
  connectedRow: null,
  connectedAt: 0,
  killswitchArmed: false,
  prevRx: 0, prevTx: 0, prevTeleT: Date.now(), peakBps: 0,
  activeExpTab: "router",
  exportMap: {},
  lastDpiFix: null,
  lastTunerWinner: null,
  pinnedSnapA: null,
  beforeVpnSnap: null,
  sanctionRows: [],
  selectedSanctionIdx: 0,
  tableFontPx: 12,
  clipTimer: null,
  duelTimer: null,
  soakTimer: null,
  consistentIps: new Set(),
  lastTrayCheckMs: Date.now(),
  lastSchedRunMs: Date.now(),
  lastSchedDayKey: ""
};

const $ = id => document.getElementById(id);
const openUrl = url => invoke("cmd_open_url", { url }).catch(() => {});
const escHtml = s => String(s ?? "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", "\"": "&quot;", "'": "&#39;" }[c]));

function toast(msg, level = "accent") {
  const box = $("toastBox");
  const el = document.createElement("div");
  el.className = `toast ${level}`;
  el.textContent = msg;
  box.appendChild(el);
  setTimeout(() => el.remove(), 3000);
}

function logConsole(tag, msg) {
  const el = $("consoleLog");
  const ts = new Date().toTimeString().slice(0, 8);
  el.textContent += `[${ts}] [${tag.padEnd(7)}] ${msg}\n`;
  el.scrollTop = el.scrollHeight;
}

function setStatus(msg, col = null) {
  const el = $("lblStatus");
  el.textContent = msg;
  el.style.color = col || "";
}

function copyText(txt, sensitive = false) {
  if (!txt) return;
  navigator.clipboard.writeText(txt).then(() => {
    if (sensitive && $("chkAutoClearClip").checked) {
      clearTimeout(S.clipTimer);
      S.clipTimer = setTimeout(() => navigator.clipboard.writeText("").catch(() => {}), 30000);
      toast("Copied! Auto-clears in 30s (Privacy).", "accent");
    } else {
      toast("Copied to clipboard!", "accent");
    }
  });
}
window.copyVal = (id, sens) => copyText($(id).value, sens);

function maskIp(ip) {
  if (!ip) return "";
  if (ip.includes(":")) { const p = ip.split(":"); return `${p[0]}:••••:${p[p.length - 1]}`; }
  const p = ip.split("."); return p.length === 4 ? `${p[0]}.•••.•••.${p[3]}` : "•••.•••";
}

function fmtRate(b) {
  if (b >= 1048576) return `${(b / 1048576).toFixed(1)} MB/s`;
  if (b >= 1024) return `${Math.round(b / 1024)} KB/s`;
  return `${Math.round(b)} B/s`;
}
function fmtTotal(b) {
  if (b >= 1073741824) return `${(b / 1073741824).toFixed(2)} GB`;
  if (b >= 1048576) return `${(b / 1048576).toFixed(1)} MB`;
  return `${Math.round(b / 1024)} KB`;
}

// =========================================================================
// Theme & Language (Full Persian RTL / English LTR)
// =========================================================================
function applyTheme(name) {
  document.documentElement.setAttribute("data-theme", name);
  invalidateThemeCache();
  $("selTheme").value = name;
  drawHistogram(S.lastScan?.rows || []);
  drawWorldMap(S.lastScan?.rows || []);
  drawHeatmap(S.history);
}

function applyLanguage(lang) {
  const L = (lang || "EN").toUpperCase();
  S.settings.language = L;
  document.documentElement.dir = L === "FA" ? "rtl" : "ltr";
  document.documentElement.lang = L === "FA" ? "fa" : "en";
  const dict = I18N[L] || I18N.EN;
  document.querySelectorAll("[data-i18n]").forEach(el => {
    const k = el.getAttribute("data-i18n");
    if (dict[k]) el.textContent = dict[k];
  });
  syncScanButtons();
  syncKillSwitchBtn();
}

function syncScanButtons() {
  const dict = I18N[S.settings?.language || "EN"] || I18N.EN;
  const b = $("btnScan");
  b.textContent = S.isScanning ? dict.btn_stop : dict.btn_start;
  b.className = S.isScanning ? "btn danger" : "btn primary";
  $("btnPause").disabled = !S.isScanning;
  $("btnPause").textContent = S.isPaused ? dict.btn_resume : dict.btn_pause;
}

function syncKillSwitchBtn() {
  const dict = I18N[S.settings?.language || "EN"] || I18N.EN;
  const b = $("btnKillSwitch");
  b.textContent = S.killswitchArmed ? dict.btn_ks_on : dict.btn_ks_off;
  b.className = S.killswitchArmed ? "btn danger sm" : "btn sm";
}

// =========================================================================
// Settings Binding & Persistence
// =========================================================================
function populateSettingsUI(cfg) {
  S.settings = cfg;
  applyTheme(cfg.theme || "Cyber Matrix");
  applyLanguage(cfg.language || "EN");

  const selP = $("selProfile");
  selP.innerHTML = "";
  Object.keys(cfg.profiles || { Default: "" }).forEach(k => {
    const o = document.createElement("option"); o.value = k; o.textContent = k; selP.appendChild(o);
  });
  selP.value = cfg.active_profile || "Default";
  $("selIsp").value = cfg.isp_name || "Wi-Fi";
  $("selPreset").value = cfg.preset || "Daily / Fast";
  $("edPorts").value = (cfg.ports && cfg.ports.length ? cfg.ports : PORT_PACKS.default16.split(",")).join(",");
  $("edCountry").value = cfg.country_filter || "";
  $("chkFastSkip").checked = !!cfg.fast_skip;
  $("chkStab").checked = !!cfg.stability_test;
  $("chkWatchdog").checked = !!cfg.watchdog_enabled;
  $("chkBestPortIp").checked = !!cfg.group_best_port;

  $("selDns").value = cfg.dns_profile || "Cloudflare (1.1.1.1)";
  $("edCustomDns").value = cfg.custom_dns || "1.1.1.1, 1.0.0.1";
  $("selMtu").value = cfg.mtu_value || "Auto";
  $("chkLanBypass").checked = !!cfg.lan_bypass;
  $("chkIranBypass").checked = !!cfg.iran_bypass;
  $("edSplitEx").value = cfg.split_excludes || "";
  $("chkAwg").checked = !!cfg.awg_enabled;
  const ap = cfg.awg_params || {};
  for (const k of ["Jc", "Jmin", "Jmax", "S1", "S2", "H1", "H2", "H3", "H4", "I1"]) {
    const el = $(`awg_${k}`);
    if (el) el.value = ap[k] ?? "";
  }
  $("edWarpPriv").value = cfg.warp_privkey || "";
  $("edWarpAddr").value = cfg.warp_address || "172.16.0.2/32";
  $("edWarpRes").value = cfg.warp_reserved || "0,0,0";

  $("edRtrHost").value = cfg.router_host || "192.168.88.1";
  $("edRtrPort").value = cfg.router_port || "443";
  $("edRtrUser").value = cfg.router_user || "admin";
  $("edRtrPass").value = cfg.router_pass || "";
  $("edRtrIface").value = cfg.router_iface || "wireguard1";
  $("edRtrComment").value = cfg.router_peer_comment || "wg-scanner";
  $("selRtrMethod").value = cfg.router_method || "REST API (HTTPS)";
  $("chkDiverse").checked = cfg.diverse_failover !== false;

  $("set_rate_pps").value = cfg.rate_pps || 350;
  $("set_timeout_s").value = cfg.timeout_s || 2.0;
  $("set_fast_skip_after").value = cfg.fast_skip_after || 30;
  $("set_stability_top_n").value = cfg.stability_top_n || 14;
  $("set_stability_probes").value = cfg.stability_probes || 5;
  $("set_quality_guard_max_ms").value = cfg.quality_guard_max_ms || 260;

  $("chkSmartPorts").checked = cfg.smart_port_priority !== false;
  $("chkStealthPacing").checked = !!cfg.stealth_pacing;
  $("chkNativePorts").checked = cfg.native_endpoint_ports !== false;
  $("chkQgVerified").checked = cfg.quality_guard_verified_only !== false;
  $("chkHotSwap").checked = cfg.hot_swap_enabled !== false;
  $("chkSafeMode").checked = cfg.safe_mode_enabled !== false;
  $("chkAutoClearClip").checked = cfg.auto_clear_clipboard !== false;
  $("chkCompactRows").checked = !!cfg.compact_rows;
  $("chkSmartRename").checked = cfg.smart_rename !== false;
  $("chkLiteMode").checked = !!cfg.lite_mode;
  $("chkAutoUpdate").checked = cfg.check_updates_on_start !== false;
  $("chkAutoRefreshSubs").checked = !!cfg.auto_refresh_subs;
  $("chkStartup").checked = !!cfg.run_at_startup;
  $("chkGlobalHotkey").checked = cfg.global_hotkey_enabled !== false;
  $("chkTrayMonitor").checked = !!cfg.tray_monitor_enabled;
  $("set_tray_monitor_min").value = cfg.tray_monitor_interval_min || 10;
  $("chkScheduler").checked = !!cfg.scheduler_enabled;
  $("set_scheduler_min").value = cfg.scheduler_interval_min || 120;
  $("edSchedTime").value = cfg.scheduler_time_hhmm || "";
  $("edSafeProcs").value = cfg.safe_processes || "";

  applyPrivacyVisuals();
  applyCompactRows();
  applyLiteMode();
  renderSubscriptionsList();
  refreshAwgStealth();
}

function collectSettings() {
  const s = structuredClone(S.settings);
  s.theme = $("selTheme").value;
  s.active_profile = $("selProfile").value;
  s.isp_name = $("selIsp").value;
  s.preset = $("selPreset").value;
  s.ports = parsePortsInput($("edPorts").value);
  s.country_filter = $("edCountry").value.trim();
  s.fast_skip = $("chkFastSkip").checked;
  s.stability_test = $("chkStab").checked;
  s.watchdog_enabled = $("chkWatchdog").checked;
  s.group_best_port = $("chkBestPortIp").checked;

  s.dns_profile = $("selDns").value;
  s.custom_dns = $("edCustomDns").value.trim();
  s.mtu_value = $("selMtu").value;
  s.lan_bypass = $("chkLanBypass").checked;
  s.iran_bypass = $("chkIranBypass").checked;
  s.split_excludes = $("edSplitEx").value.trim();
  s.awg_enabled = $("chkAwg").checked;
  s.awg_params = {};
  for (const k of ["Jc", "Jmin", "Jmax", "S1", "S2", "H1", "H2", "H3", "H4", "I1"]) {
    s.awg_params[k] = $(`awg_${k}`).value.trim();
  }
  s.warp_privkey = $("edWarpPriv").value.trim();
  s.warp_address = $("edWarpAddr").value.trim() || "172.16.0.2/32";
  s.warp_reserved = $("edWarpRes").value.trim() || "0,0,0";
  s.router_host = $("edRtrHost").value.trim();
  s.router_port = $("edRtrPort").value.trim();
  s.router_user = $("edRtrUser").value.trim();
  s.router_pass = $("edRtrPass").value;
  s.router_iface = $("edRtrIface").value.trim();
  s.router_peer_comment = $("edRtrComment").value.trim();
  s.router_method = $("selRtrMethod").value;
  s.diverse_failover = $("chkDiverse").checked;

  s.rate_pps = Math.max(10, parseInt($("set_rate_pps").value, 10) || 350);
  s.timeout_s = Math.max(0.5, parseFloat($("set_timeout_s").value) || 2.0);
  s.fast_skip_after = Math.max(5, parseInt($("set_fast_skip_after").value, 10) || 30);
  s.stability_top_n = Math.max(1, parseInt($("set_stability_top_n").value, 10) || 14);
  s.stability_probes = Math.max(1, parseInt($("set_stability_probes").value, 10) || 5);
  s.quality_guard_max_ms = Math.max(30, parseFloat($("set_quality_guard_max_ms").value) || 260);
  s.smart_port_priority = $("chkSmartPorts").checked;
  s.stealth_pacing = $("chkStealthPacing").checked;
  s.native_endpoint_ports = $("chkNativePorts").checked;
  s.quality_guard_verified_only = $("chkQgVerified").checked;
  s.hot_swap_enabled = $("chkHotSwap").checked;
  s.safe_mode_enabled = $("chkSafeMode").checked;
  s.auto_clear_clipboard = $("chkAutoClearClip").checked;
  s.compact_rows = $("chkCompactRows").checked;
  s.smart_rename = $("chkSmartRename").checked;
  s.lite_mode = $("chkLiteMode").checked;
  s.check_updates_on_start = $("chkAutoUpdate").checked;
  s.auto_refresh_subs = $("chkAutoRefreshSubs").checked;
  s.run_at_startup = $("chkStartup").checked;
  s.global_hotkey_enabled = $("chkGlobalHotkey").checked;
  s.tray_monitor_enabled = $("chkTrayMonitor").checked;
  s.tray_monitor_interval_min = Math.max(2, parseInt($("set_tray_monitor_min").value, 10) || 10);
  s.scheduler_enabled = $("chkScheduler").checked;
  s.scheduler_interval_min = Math.max(10, parseInt($("set_scheduler_min").value, 10) || 120);
  s.scheduler_time_hhmm = $("edSchedTime").value.trim();
  s.safe_processes = $("edSafeProcs").value.trim();

  // Save Per-ISP profile
  s.per_isp_profiles = s.per_isp_profiles || {};
  s.per_isp_profiles[s.isp_name] = {
    ports: [...s.ports], mtu_value: s.mtu_value, awg_enabled: s.awg_enabled,
    awg_params: { ...s.awg_params }, preset: s.preset
  };
  S.settings = s;
  return s;
}

async function saveSettingsNow(silent = false) {
  const s = collectSettings();
  try {
    const msg = await invoke("cmd_save_settings", { settings: s });
    if (!silent) toast(msg, "accent");
  } catch (e) { toast(String(e), "error"); }
}

function applyPrivacyVisuals() {
  const p = !!S.settings?.privacy_mode;
  $("btnPrivacy").classList.toggle("active", p);
  $("edKgPriv").type = p ? "password" : "text";
  $("edWarpPriv").type = p ? "password" : "text";
  renderResultsTable();
}

function applyCompactRows() {
  document.documentElement.style.setProperty("--row-pad", $("chkCompactRows").checked ? "3px" : "6px");
}

function applyLiteMode() {
  document.body.classList.toggle("lite-mode", $("chkLiteMode").checked);
}

function renderSubscriptionsList() {
  const box = $("subList");
  if (!box) return;
  const subs = S.settings?.subscriptions || [];
  box.innerHTML = "";
  if (!subs.length) {
    box.innerHTML = `<div class="c-mut" style="font-size:11.5px;">No saved subscriptions yet. Add a URL above to auto-sync WireGuard servers!</div>`;
    return;
  }
  subs.forEach((sub, idx) => {
    const row = document.createElement("div");
    row.className = "row";
    row.style.cssText = "padding:4px 7px; border-radius:6px; background:var(--surface); border:1px solid var(--border);";
    row.innerHTML = `
      <input type="checkbox" ${sub.enabled ? "checked" : ""} data-sub-tog="${idx}" />
      <strong style="min-width:110px;">${escHtml(sub.name || "Sub #" + (idx + 1))}</strong>
      <span class="mono c-mut" style="flex:1; overflow:hidden; text-overflow:ellipsis; white-space:nowrap;">${escHtml(sub.url)}</span>
      <button class="btn danger sm" data-sub-del="${idx}">✕</button>
    `;
    row.querySelector(`[data-sub-tog="${idx}"]`).onchange = ev => {
      S.settings.subscriptions[idx].enabled = ev.target.checked;
      saveSettingsNow(true);
    };
    row.querySelector(`[data-sub-del="${idx}"]`).onclick = () => {
      S.settings.subscriptions.splice(idx, 1);
      renderSubscriptionsList();
      saveSettingsNow(true);
    };
    box.appendChild(row);
  });
}

async function runSmartConnect() {
  if (S.isScanning) return toast("Wait for current scan to finish.", "warn");
  const isFa = S.settings?.language === "FA";
  toast(isFa ? "⚡ اتصال هوشمند: اسکن و انتخاب بهترین سرور..." : "⚡ Smart Connect: Scanning for best Verified server...", "info");
  await runScan("full");
  const qgMax = parseFloat($("set_quality_guard_max_ms").value) || 260;
  const best = (S.displayedRows || []).find(r => !r.blacklisted && r.crypto_status === "VERIFIED" && r.ping_ms <= qgMax)
    || (S.displayedRows || []).find(r => !r.blacklisted && r.crypto_status !== "SPOOFED");
  if (!best) {
    toast(isFa ? "سرور تاییدشده‌ای برای اتصال هوشمند پیدا نشد." : "No verified server found for Smart Connect.", "error");
    return;
  }
  $("chkWatchdog").checked = true;
  await saveSettingsNow(true);
  await connectRow(best);
}

function openConfigCleanerModal() {
  if (!S.displayedRows.length) return toast("Run a scan first.", "warn");
  const aliveIps = [...new Set(S.displayedRows.filter(r => !r.blacklisted && r.crypto_status !== "SPOOFED").map(r => r.ip))];
  const curSrc = (S.settings.profiles || {})[S.settings.active_profile] || "";
  openModal(`
    <div class="sec-title">🧹 DEAD CONFIG CLEANER &amp; ALIVE-ONLY EXPORT</div>
    <p class="c-mut" style="font-size:12.5px; line-height:1.6;">
      Detected <strong style="color:var(--accent);">${aliveIps.length}</strong> unique alive server IP(s) from the latest scan.<br/>
      Export a clean ZIP containing ONLY working configs (with Smart Rename if enabled), or move dead <code>.conf</code> files from your source folder into a <code>Dead/</code> subfolder.
    </p>
    <div class="row" style="margin-top:8px;">
      <button class="btn primary" id="btnModCleanZip">📦 Export Alive-Only Clean ZIP</button>
      <button class="btn danger" id="btnModMoveDead">🗂 Move Dead .conf → Dead/ Folder</button>
      <div class="spacer"></div>
      <button class="btn" onclick="closeModal()">Close</button>
    </div>
  `);
  $("btnModCleanZip").onclick = async () => {
    try {
      const msg = await invoke("cmd_export_clean_alive", { rows: S.displayedRows, settings: collectSettings() });
      toast(msg, "accent"); closeModal();
    } catch (e) { if (String(e) !== "Cancelled") toast(String(e), "error"); }
  };
  $("btnModMoveDead").onclick = async () => {
    if (!confirm(`Move all non-responding .conf files in:\n${curSrc}\ninto a 'Dead/' subfolder?`)) return;
    try {
      const msg = await invoke("cmd_move_dead_configs", { folderPath: curSrc, aliveIps });
      toast(msg, "accent"); logConsole("CLEANER", msg); closeModal();
    } catch (e) { toast(String(e), "warn"); }
  };
}

function openCleanIpInjectorModal() {
  const best = getSelectedRow();
  const defIp = best ? best.ip : "162.159.192.1";
  const defPort = best ? best.port : 2408;
  openModal(`
    <div class="sec-title">💉 CLEAN IP INJECTOR (WARP / MULTI-CONFIG ENDPOINT REWRITER)</div>
    <p class="c-mut" style="font-size:12px;">Replaces <code>Endpoint =</code> across ALL loaded configs with your chosen Clean IP &amp; Port and exports a ready-to-use ZIP pack.</p>
    <div class="row">
      <span class="c-mut">Clean IP:</span><input type="text" id="edInjIp" class="mono" style="flex:1;" value="${escHtml(defIp)}" />
      <span class="c-mut">Port:</span><input type="number" id="edInjPort" class="mono" style="width:90px;" value="${defPort}" />
    </div>
    <div class="row">
      <button class="btn primary" id="btnDoInject">💉 Inject &amp; Save ZIP</button>
      <div class="spacer"></div>
      <button class="btn" onclick="closeModal()">Close</button>
    </div>
  `);
  $("btnDoInject").onclick = async () => {
    const ip = $("edInjIp").value.trim();
    const port = parseInt($("edInjPort").value, 10) || 2408;
    try {
      const msg = await invoke("cmd_inject_clean_ip", { cleanIp: ip, cleanPort: port, settings: collectSettings() });
      toast(msg, "accent"); closeModal();
    } catch (e) { if (String(e) !== "Cancelled") toast(String(e), "error"); }
  };
}

function openOnboardingModal() {
  const isFa = S.settings?.language === "FA";
  openModal(isFa ? `
    <div dir="rtl" style="display:flex; flex-direction:column; gap:10px;">
      <div class="sec-title">✨ خوش آمدید به WG Scanner Ultimate (نسخه Rust)</div>
      <div style="font-size:13px; line-height:1.7;">
        <strong>۱. بارگذاری فوق‌سریع کانفیگ‌ها:</strong> کافیست یک یا چند فایل <code>.conf</code>، بسته <code>.zip</code> یا پوشه را روی پنجره بکشید و رها کنید — اسکن بلافاصله شروع می‌شود! یا از دکمه <strong>Paste / URL</strong> برای پست‌های تلگرام استفاده کنید.<br/>
        <strong>۲. انتخاب پکیج پورت‌ها و اسکن دقیق:</strong> از منوی <strong>Port Packs</strong> (شامل ۱۶ پورت جامع، ۳۶ پورت Discovery و ۵۴ پورت رسمی WARP) استفاده کنید؛ موتور <code>Noise_IKpsk2</code> سرورهای واقعی (✓ VER) را از پاسخ‌های فیک DPI جدا می‌کند.<br/>
        <strong>۳. اتصال هوشمند و اشتراک‌گذاری:</strong> با دکمه <strong>⚡ اتصال هوشمند</strong> به بهترین سرور وصل شوید، یا با <strong>TG Post / Clean ZIP / QR</strong> خروجی تمیز بگیرید.<br/>
        <span class="c-mut" style="font-size:11.5px;">💡 نکته ویندوز: اگر بار اول پنجره Unknown Publisher آمد، تیک Always ask را بردارید و Run بزنید. برای سوییچ آنی Hot-Swap و Kill-Switch دکمه <strong>Elevate Admin</strong> را بزنید.</span>
      </div>
      <div class="row">
        <button class="btn primary" id="btnOnbDone">بزن بریم! 🚀</button>
        <div class="spacer"></div>
        <button class="btn sm" id="btnOnbLang">Switch to English</button>
      </div>
    </div>
  ` : `
    <div style="display:flex; flex-direction:column; gap:10px;">
      <div class="sec-title">✨ Welcome to WG Scanner Ultimate (Quantum Apex Rust)</div>
      <div style="font-size:13px; line-height:1.65;">
        <strong>1. Instant Multi-File Drop:</strong> Drag &amp; drop 1 or multiple <code>.conf</code> files, <code>.zip</code> packs, or folders anywhere on the window to auto-load and start scanning immediately — or click <strong>Paste / URL</strong> for Telegram posts.<br/>
        <strong>2. Complete Port Packs &amp; Anti-Spoof Scan:</strong> Choose from 8 Port Packs (16 Universal, 36 Discovery, 54 WARP, 64 Matrix). Genuine <code>Noise_IKpsk2</code> verification separates real servers (✓ VER) from fake DPI traps.<br/>
        <strong>3. Smart Connect &amp; Clean Exports:</strong> Click <strong>⚡ Smart</strong> to scan + auto-connect + arm Watchdog, or export clean alive ZIPs, Telegram summaries, Sing-box/Mihomo/MikroTik configs, and QR cards.<br/>
        <span class="c-mut" style="font-size:11.5px;">💡 Tip: Click <strong>Elevate Admin</strong> for &lt;100ms Live Hot-Swap &amp; Firewall Kill-Switch. Press <code>Ctrl+K</code> anytime for Command Palette.</span>
      </div>
      <div class="row">
        <button class="btn primary" id="btnOnbDone">Let's Go! 🚀</button>
        <div class="spacer"></div>
        <button class="btn sm" id="btnOnbLang">تغییر به فارسی 🇮🇷</button>
      </div>
    </div>
  `);
  $("btnOnbDone").onclick = () => {
    S.settings.onboarding_done = true;
    saveSettingsNow(true);
    closeModal();
  };
  $("btnOnbLang").onclick = () => {
    applyLanguage(S.settings.language === "FA" ? "EN" : "FA");
    saveSettingsNow(true);
    openOnboardingModal();
  };
}

let PENDING_UPDATE = null;
async function checkUpdates(silent = true) {
  try {
    const info = await invoke("cmd_check_update");
    if (info.has_update) {
      PENDING_UPDATE = info;
      const isFa = S.settings?.language === "FA";
      $("lblUpdateText").textContent = isFa
        ? `✨ نسخه جدید v${info.latest_version} آماده دانلود است! (نسخه فعلی: v${info.current_version} — با تایید خودکار SHA-256)`
        : `✨ Update v${info.latest_version} available! (Current: v${info.current_version} — Verified with SHA-256)`;
      $("updateBanner").classList.add("open");
    } else if (!silent) {
      toast(`You are on the latest version (v${info.current_version})!`, "accent");
    }
  } catch (e) {
    if (!silent) toast(String(e), "warn");
  }
}

async function handleIncomingPaths(paths) {
  if (!paths || !paths.length) return;
  try {
    const res = await invoke("cmd_load_sources", { paths });
    if (res.servers && res.servers.length) {
      if (paths.length === 1) {
        S.settings.profiles[S.settings.active_profile] = paths[0];
      }
      const cf = $("edCountry").value.trim().toLowerCase();
      if (cf) {
        const terms = cf.split(/[,;|]+/).map(x => x.trim()).filter(Boolean);
        const anyMatch = res.servers.some(s => {
          const hay = `${s.name} ${s.location} ${s.country} ${s.ip}`.toLowerCase();
          return terms.some(t => hay.includes(t));
        });
        if (!anyMatch) $("edCountry").value = "";
      }
      $("lblSource").textContent = `| ${res.description}`;
      $("lblSource").style.color = "var(--accent)";
      await saveSettingsNow(true);
      switchPage(0);
      const isFa = S.settings?.language === "FA";
      toast(
        isFa
          ? `⚡ ${res.servers.length} سرور از ${paths.length} فایل بارگذاری شد — شروع اسکن خودکار...`
          : `⚡ Loaded ${res.servers.length} server(s) from ${paths.length} item(s) — Starting scan...`,
        "accent"
      );
      logConsole("DROP", `Auto-scanning ${res.description} (${paths.length} item(s))`);
      if (S.isScanning) {
        await invoke("cmd_stop_scan");
        await new Promise(r => setTimeout(r, 450));
      }
      if (!S.isScanning) runScan("full");
    } else {
      toast(
        S.settings?.language === "FA"
          ? "هیچ فایل WireGuard معتبر (.conf یا .zip) پیدا نشد."
          : "No valid WireGuard .conf / .zip found in item(s).",
        "warn"
      );
    }
  } catch (e) { toast(String(e), "error"); }
}

async function refreshAwgStealth() {
  const enabled = $("chkAwg").checked;
  const params = {};
  for (const k of ["Jc", "Jmin", "Jmax", "S1", "S2", "H1", "H2", "H3", "H4", "I1"]) params[k] = $(`awg_${k}`).value.trim();
  $("lblAwgBadge").textContent = enabled ? `AWG: ON (Jc=${params.Jc}, S1=${params.S1})` : "AWG: OFF";
  $("lblAwgBadge").style.color = enabled ? "var(--accent)" : "var(--muted)";
  try {
    const st = await invoke("cmd_analyze_awg_stealth", { enabled, params });
    const warn = st.issues.length ? ` | ⚠ ${st.issues[0]}` : "";
    $("lblAwgStealth").textContent = enabled
      ? `AWG Stealth: ${st.score}/100 (${st.level}) • ${st.init_bytes}B • Entropy: ${st.init_entropy} bits/B${warn}`
      : `Standard WireGuard (${st.init_bytes}B • Entropy ${st.init_entropy})`;
    $("lblAwgStealth").style.color = !st.valid ? "var(--red)" : st.score >= 75 ? "var(--accent)" : "var(--yellow)";
  } catch {}
}

// =========================================================================
// Source Loading & Scanning Engine
// =========================================================================
async function loadActiveProfileSource() {
  const prof = S.settings.active_profile;
  const src = (S.settings.profiles || {})[prof];
  if (!src) return;
  try {
    const res = await invoke("cmd_load_source", { path: src });
    if (res.servers.length) {
      $("lblSource").textContent = `| ${res.description}`;
      $("lblSource").style.color = "var(--accent)";
      logConsole("IMPORT", `Loaded ${res.description} from ${src}`);
    } else {
      $("lblSource").textContent = "| No .conf / .zip found";
      $("lblSource").style.color = "var(--yellow)";
    }
  } catch {}
}

async function runScan(mode = "full", extra = {}) {
  if (S.isScanning) {
    await invoke("cmd_stop_scan");
    setStatus("Stopping scan...", "var(--yellow)");
    return;
  }
  const settings = collectSettings();
  S.isScanning = true; S.isPaused = false;
  CyberRadar.scanning = true;
  syncScanButtons();
  $("progFill").style.width = "3%";
  setStatus(`Running Rust ${mode} scan...`);

  try {
    const res = await invoke("cmd_start_scan", {
      req: {
        settings, mode,
        cidr_text: extra.cidr_text || "",
        cidr_pubkey: extra.cidr_pubkey || "",
        cidr_ports: extra.cidr_ports || "",
        target_row: extra.target_row || null
      }
    });
    S.lastScan = res;
    renderScanResults(res, mode === "discover18");
    await refreshHistoryUI();
    await refreshExports();
    if (res.rows && res.rows.length) {
      const top = res.rows[0];
      const msg = S.settings?.language === "FA"
        ? `✓ اسکن در ${res.elapsed_s}ث تمام شد | بهترین: ${top.name} (${Math.round(top.ping_ms)}ms • ${top.rank_grade} • wg:${top.port}) — ${res.reachable_locations}/${res.total_servers} سرور فعال!`
        : `✓ Done in ${res.elapsed_s}s | Best: ${top.name} (${Math.round(top.ping_ms)}ms • ${top.rank_grade} • wg:${top.port}) — ${res.reachable_locations}/${res.total_servers} reachable!`;
      toast(msg, "accent");
    } else {
      toast(S.settings?.language === "FA"
        ? `اسکن در ${res.elapsed_s}ث تمام شد — هیچ پورت/سرور فعالی پاسخ نداد.`
        : `Scan done in ${res.elapsed_s}s — 0 reachable endpoints.`, "warn");
    }
  } catch (e) {
    toast(String(e), "error");
    setStatus(`Scan error: ${e}`, "var(--red)");
  } finally {
    S.isScanning = false; S.isPaused = false;
    CyberRadar.scanning = false;
    syncScanButtons();
  }
}

function renderScanResults(scan, isDiscover = false) {
  $("progFill").style.width = "100%";
  const f = scan.forensics || { verified: 0, cookie: 0, spoofed: 0 };
  $("lblForensics").textContent = `Done ${scan.elapsed_s}s | ✓ Verified: ${f.verified} • ⚠ Cookie: ${f.cookie} • ✕ Spoofed: ${f.spoofed}`;

  // Port health table
  const tb = $("tbodyPorts"); tb.innerHTML = "";
  const workingPorts = [];
  for (const p of scan.ports || []) {
    const st = scan.port_stats[p] || { replied: 0, total: 1, best_ms: null, skipped: false };
    const ratio = st.replied / Math.max(1, st.total);
    const pct = Math.round(ratio * 100);
    if (st.replied > 0) workingPorts.push(p);
    const cls = st.replied === 0 ? "c-red" : ratio >= 0.4 ? "c-acc" : "c-yel";
    const bestS = st.best_ms != null ? `${Math.round(st.best_ms)}ms` : (st.skipped ? "SKIP" : "DEAD");
    const tr = document.createElement("tr");
    tr.innerHTML = `<td class="${cls}">wg:${p}</td><td class="${cls}">${"█".repeat(Math.round(ratio * 6))}${"░".repeat(6 - Math.round(ratio * 6))} ${pct}%</td><td class="${cls}">${st.replied}/${st.total}</td><td class="${cls}">${bestS}</td>`;
    tb.appendChild(tr);
  }

  if (isDiscover && workingPorts.length) {
    if (confirm(`Found ${workingPorts.length} working port(s): ${workingPorts.join(",")}\nApply as active scan ports?`)) {
      $("edPorts").value = workingPorts.join(",");
      saveSettingsNow(true);
    }
  }

  // KPI cards + Scan-vs-Scan Delta
  const prevSame = S.history.find(h => h.isp === S.settings.isp_name);
  if (scan.rows.length) {
    const top = scan.rows[0];
    let delta = "";
    if (prevSame?.top5?.length) {
      const d = top.ping_ms - prevSame.top5[0].ping_ms;
      if (Math.abs(d) >= 1) delta = ` (${d < 0 ? "▼" : "▲"}${Math.round(Math.abs(d))})`;
    }
    $("kpiPing").textContent = `${Math.round(top.ping_ms)}ms${delta}`;
    $("kpiGrade").textContent = `${top.rank_grade} • MOS ${top.mos}`;
  } else {
    $("kpiPing").textContent = "-- ms";
    $("kpiGrade").textContent = "NONE";
  }
  $("kpiPorts").textContent = `${workingPorts.length} / ${(scan.ports || []).length}`;
  $("kpiLocs").textContent = String(scan.reachable_locations || 0);

  drawHistogram(scan.rows);
  drawWorldMap(scan.rows);
  renderResultsTable();
  setStatus(`Done in ${scan.elapsed_s}s — ${scan.answered_combos} replies (${scan.reachable_locations} locations)`, scan.answered_combos ? "var(--accent)" : "var(--red)");
}

function rerankRows(rows, scenario) {
  const sc = scenario.toLowerCase();
  return [...rows].sort((a, b) => {
    const k = r => {
      const bl = r.blacklisted ? 1 : 0, sp = r.crypto_status === "SPOOFED" ? 1 : 0;
      if (sc.includes("gaming")) return [bl, sp, r.burst_loss, -r.mos, r.p95_ms, r.jitter_ms];
      if (sc.includes("stream")) return [bl, sp, r.crypto_status === "COOKIE" ? 1 : 0, r.loss_pct, -r.trust_pct, r.avg_ms];
      if (sc.includes("dpi")) return [bl, sp, [443, 53, 123, 80, 2408].includes(r.port) ? 0 : 1, r.loss_pct, -r.score];
      return [bl, sp, -r.score, r.avg_ms];
    };
    const ka = k(a), kb = k(b);
    for (let i = 0; i < ka.length; i++) if (ka[i] !== kb[i]) return ka[i] - kb[i];
    return 0;
  });
}

function renderResultsTable() {
  const tb = $("tbodyRes"); tb.innerHTML = "";
  if (!S.lastScan || !S.lastScan.rows) { S.displayedRows = []; return; }

  let rows = rerankRows(S.lastScan.rows, S.rerank);
  if ($("chkBestPortIp").checked) {
    const counts = new Map();
    rows.forEach(r => counts.set(r.ip, (counts.get(r.ip) || 0) + 1));
    const seen = new Set();
    rows = rows.filter(r => { if (seen.has(r.ip)) return false; seen.add(r.ip); r.extra_open_ports = (counts.get(r.ip) || 1) - 1; return true; });
  } else {
    rows.forEach(r => r.extra_open_ports = 0);
  }

  const q = $("edSearch").value.trim().toLowerCase();
  const vf = $("selViewFilter").value;
  const favs = new Set(S.settings.favorites || []);
  const notes = S.settings.server_notes || {};
  const privMode = !!S.settings.privacy_mode;

  rows = rows.filter(r => {
    r.favorite = favs.has(r.ip) || favs.has(r.id);
    if (vf === "Verified" && r.crypto_status !== "VERIFIED") return false;
    if (vf === "Favs" && !r.favorite) return false;
    if (vf === "NoBL" && r.blacklisted) return false;
    const note = notes[r.ip] || "";
    if (q && !(r.name.toLowerCase().includes(q) || String(r.port).includes(q) || r.ip.includes(q) || note.toLowerCase().includes(q))) return false;
    return true;
  });

  if (S.sortCol) {
    const col = S.sortCol, asc = S.sortAsc ? 1 : -1;
    rows.sort((a, b) => {
      const va = a[col], vb = b[col];
      return typeof va === "number" ? (va - vb) * asc : String(va).localeCompare(String(vb)) * asc;
    });
  }

  S.displayedRows = rows;
  const frag = document.createDocumentFragment();
  rows.slice(0, 400).forEach((r, i) => {
    const cls = (r.blacklisted || r.loss_pct >= 35 || r.crypto_status === "SPOOFED") ? "c-red"
      : r.rank_grade === "S+" ? "c-acc" : ["A+", "A"].includes(r.rank_grade) ? "c-blue" : r.rank_grade === "B" ? "c-yel" : "c-org";
    const cIcon = r.crypto_status === "VERIFIED" ? "✓ VER" : r.crypto_status === "COOKIE" ? "⚠ COK" : "✕ FAKE";
    const note = notes[r.ip] ? ` 📝 ${escHtml(notes[r.ip])}` : "";
    const extraP = r.extra_open_ports > 0 ? ` +${r.extra_open_ports}p` : "";
    const badge = r.gaming_badge ? ` ${escHtml(r.gaming_badge)}` : "";
    const consBadge = S.consistentIps.has(r.ip) ? " 💎" : "";
    const pinS = `${r.trust_pct ? r.trust_pct + "%" : ""} ${r.favorite ? "★" : r.blacklisted ? "✕" : ""}`.trim();
    const safeName = escHtml(r.name);
    const safeIp = escHtml(privMode ? maskIp(r.ip) : r.ip);

    const tr = document.createElement("tr");
    tr.dataset.rowId = r.id;
    tr.className = cls + (S.selectedIds.has(r.id) ? " selected" : "");
    tr.innerHTML = `<td>${i + 1}</td><td>${escHtml(r.rank_grade)} ${Math.round(r.score)}</td><td>${r.mos.toFixed(1)}</td><td>${cIcon}</td>
      <td>${Math.round(r.ping_ms)}</td><td>${Math.round(r.avg_ms)}</td><td>${r.tested ? Math.round(r.p95_ms) : "-"}</td>
      <td>${r.tested ? r.jitter_ms.toFixed(1) : "-"}</td><td>${r.tested ? Math.round(r.loss_pct) + "%" : "-"}</td>
      <td>${r.tested ? r.burst_loss : "-"}</td><td>wg:${r.port}</td>
      <td class="left" title="${safeName}">${safeName}${consBadge}${badge}${extraP}${note}</td>
      <td>${safeIp}</td><td>${pinS}</td>`;
    tr.onclick = ev => {
      if (!ev.ctrlKey) S.selectedIds.clear();
      S.selectedIds.add(r.id);
      syncRowSelectionDom();
    };
    tr.ondblclick = () => openLiveDuelModal([r]);
    tr.oncontextmenu = ev => { ev.preventDefault(); S.selectedIds = new Set([r.id]); syncRowSelectionDom(); showContextMenu(ev.clientX, ev.clientY, r); };
    frag.appendChild(tr);
  });
  tb.appendChild(frag);
}

function syncRowSelectionDom() {
  const rows = $("tbodyRes").children;
  for (let i = 0; i < rows.length; i++) {
    rows[i].classList.toggle("selected", S.selectedIds.has(rows[i].dataset.rowId));
  }
}

function getSelectedRows() {
  const picked = S.displayedRows.filter(r => S.selectedIds.has(r.id));
  return picked.length ? picked : (S.displayedRows.length ? [S.displayedRows[0]] : []);
}
function getSelectedRow() { return getSelectedRows()[0] || null; }

// =========================================================================
// Connect, Disconnect, Telemetry & Watchdog
// =========================================================================
async function connectRow(row) {
  if (!row) { toast("Select a server first.", "warn"); return; }
  setStatus(`Connecting to ${row.name} (wg:${row.port})...`, "var(--yellow)");
  try {
    const msg = await invoke("cmd_connect_row", { row, settings: collectSettings() });
    S.connectedRow = row; S.connectedAt = Date.now(); S.peakBps = 0;
    $("lblTeleStatus").textContent = `● CONNECTED: ${row.name} (wg:${row.port})`;
    $("lblTeleStatus").className = "tele-status connected";
    setStatus(msg, "var(--accent)");
    toast(msg, "accent");
    logConsole("TUNNEL", msg);
  } catch (e) { toast(String(e), "error"); setStatus(String(e), "var(--red)"); }
}

async function disconnectTunnel() {
  try {
    const msg = await invoke("cmd_disconnect_tunnel");
    S.connectedRow = null; S.killswitchArmed = false;
    syncKillSwitchBtn();
    $("lblTeleStatus").textContent = "● DISCONNECTED";
    $("lblTeleStatus").className = "tele-status";
    $("lblTeleStats").textContent = "↓ 0 B/s  ↑ 0 B/s  |  Tot: 0 KB  |  HS: -  |  Peak: 0 Mb";
    toast(msg, "info");
    logConsole("TUNNEL", msg);
  } catch (e) { toast(String(e), "error"); }
}

async function pollTelemetry() {
  try {
    const t = await invoke("cmd_get_telemetry");
    const now = Date.now();
    const dt = Math.max(0.5, (now - S.prevTeleT) / 1000);
    if (t) {
      const rxR = Math.max(0, (t.rx_bytes - S.prevRx) / dt);
      const txR = Math.max(0, (t.tx_bytes - S.prevTx) / dt);
      S.prevRx = t.rx_bytes; S.prevTx = t.tx_bytes; S.prevTeleT = now;
      if (rxR > S.peakBps) S.peakBps = rxR;
      Sparkline.push(rxR, txR);
      const hs = t.hs_age_s;
      const hsS = hs < 0 ? "⏳ sync" : hs <= 90 ? `🟢 ${hs}s` : hs <= 145 ? `🟡 ${hs}s` : `🔴 ${hs}s`;
      const peakMb = ((S.peakBps * 8) / 1e6).toFixed(1);
      $("lblTeleStats").textContent = `↓ ${fmtRate(rxR)}  ↑ ${fmtRate(txR)}  |  Tot ${fmtTotal(t.rx_bytes + t.tx_bytes)}  |  HS ${hsS}  |  Peak ${peakMb}Mb`;
      if (!S.connectedRow) {
        $("lblTeleStatus").textContent = "● ACTIVE (WGScannerActive)";
        $("lblTeleStatus").className = "tele-status connected";
      }
      // Watchdog auto-switch if stale > 165s & Safe Mode clear
      if ($("chkWatchdog").checked && S.connectedRow && hs > 165 && !S.isScanning) {
        const safe = $("chkSafeMode").checked && await invoke("cmd_check_safe_mode", { processesCsv: $("edSafeProcs").value });
        if (!safe) { toast("Watchdog: stale handshake — switching to next server!", "warn"); connectNextServer(); }
      }
    } else {
      Sparkline.push(0, 0);
    }
  } catch {}
}

function connectNextServer() {
  const qgMax = parseFloat($("set_quality_guard_max_ms").value) || 260;
  const qgVer = $("chkQgVerified").checked;
  let pool = S.displayedRows.filter(r => !r.blacklisted && r.crypto_status !== "SPOOFED" && r.ping_ms <= qgMax && (!qgVer || r.crypto_status === "VERIFIED"));
  if (!pool.length) pool = S.displayedRows.filter(r => !r.blacklisted);
  if (!pool.length) return;
  const curIdx = S.connectedRow ? pool.findIndex(r => r.id === S.connectedRow.id) : -1;
  connectRow(pool[(curIdx + 1) % pool.length]);
}

// =========================================================================
// Modals: Developer Profile, Command Palette, QR, Share Cards, Duel, Soak, Trace, Converter, Diff
// =========================================================================
function openModal(html) {
  clearInterval(S.duelTimer); clearInterval(S.soakTimer);
  S.duelTimer = null; S.soakTimer = null;
  $("modalBody").innerHTML = html;
  $("modalBackdrop").classList.add("open");
}
function closeModal() {
  clearInterval(S.duelTimer); clearInterval(S.soakTimer);
  S.duelTimer = null; S.soakTimer = null;
  $("modalBackdrop").classList.remove("open");
}
$("modalBackdrop").onclick = ev => { if (ev.target === $("modalBackdrop")) closeModal(); };

function openDeveloperProfileModal() {
  const b = S.boot;
  openModal(`
    <div class="dev-hero">
      <div class="dev-avatar">AD</div>
      <div style="flex:1;">
        <div style="font-size:18px; font-weight:800;">${b.creator_name}</div>
        <div style="color:var(--accent); font-weight:700; font-size:12.5px; margin-top:2px;">★ ${b.creator_role}</div>
        <div class="mono c-mut" style="font-size:11.5px; margin-top:3px;">${b.app_name} v${b.app_version} (Rust Core) • ${b.creator_tagline}</div>
      </div>
    </div>
    <div class="sec-title">CONNECT WITH THE DEVELOPER</div>
    <div class="soc-big-row">
      <button class="soc-big tg" onclick="openUrl('${b.creator_url}')">${SVG_ICONS.telegram}<span>Telegram &nbsp;•&nbsp; ${b.creator_handle} &nbsp;(t.me/airezvm)</span></button>
      <button class="btn" onclick="copyText('${b.creator_handle}')">Copy</button>
    </div>
    <div class="soc-big-row">
      <button class="soc-big ig" onclick="openUrl('${b.creator_ig_url}')">${SVG_ICONS.instagram}<span>Instagram &nbsp;•&nbsp; ${b.creator_ig_handle} &nbsp;(instagram.com/airezam)</span></button>
      <button class="btn" onclick="copyText('${b.creator_ig_handle}')">Copy</button>
    </div>
    <div class="soc-big-row">
      <button class="soc-big gh" onclick="openUrl('${b.creator_gh_url}')">${SVG_ICONS.github}<span>GitHub &nbsp;•&nbsp; ${b.creator_gh_handle} &nbsp;(github.com/airezam)</span></button>
      <button class="btn" onclick="copyText('${b.creator_gh_handle}')">Copy</button>
    </div>
    <div class="c-mut" style="font-size:11.5px; line-height:1.5;">
      • 100% Pure Rust Async UDP Engine (Tokio + Noise_IKpsk2 + AmneziaWG 1.0/1.5/2.0)<br/>
      • DPI Fingerprinter, 10s Speed Curve, Auto-MTU, DoH/DoT &amp; Anti-Sanction DNS Switcher<br/>
      • Zero-Clutter Storage (%APPDATA% + DPAPI) • &lt;100ms Hot-Swap • Bulletproof Kill-Switch
    </div>
    <div class="row"><div class="spacer"></div><button class="btn primary" onclick="closeModal()">Close</button></div>
  `);
}

function showCanvasPngModal(title, canvas, filename) {
  const dataUrl = canvas.toDataURL("image/png");
  openModal(`
    <div class="sec-title">${escHtml(title)}</div>
    <div style="text-align:center;"><img src="${dataUrl}" style="max-width:100%; max-height:62vh; border-radius:10px; border:1px solid var(--border);"/></div>
    <div class="row">
      <button class="btn primary" id="btnModSavePng">Save PNG</button>
      <button class="btn blue" id="btnModCopyPng">Copy Image (Telegram Ctrl+V)</button>
      <div class="spacer"></div>
      <button class="btn" onclick="closeModal()">Close</button>
    </div>
  `);
  $("btnModSavePng").onclick = async () => {
    try { toast(await invoke("cmd_save_png_base64", { defaultName: filename, b64Png: dataUrl }), "accent"); } catch {}
  };
  $("btnModCopyPng").onclick = async () => {
    try {
      const blob = await (await fetch(dataUrl)).blob();
      await navigator.clipboard.write([new ClipboardItem({ "image/png": blob })]);
      toast("PNG Image copied! Paste directly into Telegram (Ctrl+V).", "accent");
    } catch { toast("Use Save PNG on this WebView version.", "warn"); }
  };
}

async function showQrModal(row) {
  if (!row) return toast("Select a server first.", "warn");
  const exp = await invoke("cmd_build_exports", { row, rows: [row], settings: collectSettings(), useWarpMultihop: false });
  const mat = await invoke("cmd_make_qr_matrix", { payload: exp.conf_qr });
  const c = document.createElement("canvas"); c.width = 340; c.height = 340;
  paintQrOnCanvas(c.getContext("2d"), mat, 0, 0, 340);
  showCanvasPngModal(`Mobile QR — ${row.name} (wg:${row.port})`, c, `wg_qr_${row.port}.png`);
}

async function openShareCard(row) {
  if (!row) return toast("Select a server first.", "warn");
  const exp = await invoke("cmd_build_exports", { row, rows: [row], settings: collectSettings(), useWarpMultihop: false });
  const mat = await invoke("cmd_make_qr_matrix", { payload: exp.conf_qr });
  const canvas = renderShareCardCanvas(row, mat, S.settings.isp_name);
  showCanvasPngModal(`Telegram Share Card PNG — ${row.name}`, canvas, `wg_card_${row.rank_grade}_p${row.port}.png`);
}

async function openMultiQrGrid() {
  if (!S.displayedRows.length) return toast("Run a scan first.", "warn");
  const pool = S.displayedRows.slice(0, 6);
  const items = [];
  const cfg = collectSettings();
  for (const r of pool) {
    const exp = await invoke("cmd_build_exports", { row: r, rows: [r], settings: cfg, useWarpMultihop: false });
    const qr = await invoke("cmd_make_qr_matrix", { payload: exp.conf_qr });
    items.push({ row: r, qr });
  }
  showCanvasPngModal(`Multi-Server QR Sheet (${items.length} Servers)`, renderMultiQrCanvas(items, cfg.isp_name), "wg_multi_qr_pack.png");
}

function openIspReportModal() {
  if (!S.lastScan) return toast("Run a scan first.", "warn");
  showCanvasPngModal(`ISP Daily Report Card — ${S.settings.isp_name}`, renderIspReportCanvas(S.lastScan, S.settings.isp_name), "wg_isp_report_card.png");
}

async function openVisualTraceroute(row) {
  if (!row) return;
  openModal(`
    <div class="sec-title">VISUAL HOP-BY-HOP TRACEROUTE BOTTLENECK CHART → ${escHtml(row.ip)}</div>
    <canvas id="traceCanvas" width="740" height="340" style="width:100%; border-radius:8px; background:var(--bg); border:1px solid var(--border);"></canvas>
    <div class="row"><span class="c-mut" id="lblTraceSt">Running non-resolving traceroute (max 16 hops)...</span><div class="spacer"></div><button class="btn primary" onclick="closeModal()">Close</button></div>
  `);
  const hops = await invoke("cmd_trace_route", { ip: row.ip });
  const c = $("traceCanvas"); if (!c) return;
  const ctx = c.getContext("2d");
  c.height = Math.max(240, 26 + hops.length * 24);
  ctx.fillStyle = cssVar("--bg"); ctx.fillRect(0, 0, c.width, c.height);
  const maxMs = Math.max(80, ...hops.map(h => h.avg_ms || 0)) * 1.15;
  let prev = 0, maxJump = 0, bnHop = -1;
  for (const hp of hops) { if (hp.avg_ms != null) { const j = hp.avg_ms - prev; if (j > maxJump && j >= 35) { maxJump = j; bnHop = hp.hop; } prev = hp.avg_ms; } }
  hops.forEach((hp, i) => {
    const y = 14 + i * 24;
    const isBn = hp.hop === bnHop;
    ctx.font = "13px Consolas, monospace";
    ctx.fillStyle = isBn ? cssVar("--red") : cssVar("--text");
    ctx.fillText(`#${String(hp.hop).padStart(2, "0")}  ${hp.ip}`, 12, y + 14);
    if (hp.avg_ms == null) {
      ctx.fillStyle = cssVar("--muted"); ctx.fillText("* (ICMP filtered / timeout)", 190, y + 14);
    } else {
      const bw = Math.max(8, (hp.avg_ms / maxMs) * 390);
      const col = isBn ? cssVar("--red") : hp.avg_ms < 45 ? cssVar("--accent") : hp.avg_ms < 110 ? cssVar("--yellow") : cssVar("--orange");
      ctx.fillStyle = col; ctx.beginPath(); ctx.roundRect(190, y + 2, bw, 14, 4); ctx.fill();
      ctx.fillText(`${Math.round(hp.avg_ms)} ms${isBn ? "  ⚡ BOTTLENECK" : ""}`, 198 + bw, y + 14);
    }
  });
  if ($("lblTraceSt")) $("lblTraceSt").textContent = `Trace complete — ${hops.length} hops analyzed.`;
}

function openLiveDuelModal(rows) {
  const list = (rows && rows.length ? rows : getSelectedRows()).slice(0, 3);
  if (!list.length) return toast("Select 1–3 servers first.", "warn");
  openModal(`
    <div class="sec-title">LIVE PARALLEL DUEL &amp; JITTER OSCILLOSCOPE (${list.length} Server${list.length > 1 ? "s" : ""})</div>
    <canvas id="duelCanvas" width="740" height="240" style="width:100%; border-radius:8px; background:var(--bg); border:1px solid var(--border);"></canvas>
    <pre class="out-box" id="duelLegend" style="max-height:95px;">Probing WireGuard handshakes every 1s...</pre>
    <div class="row"><div class="spacer"></div><button class="btn primary" onclick="closeModal()">Close</button></div>
  `);
  const series = list.map(() => []);
  const cols = [cssVar("--accent"), cssVar("--blue"), "#c084fc"];
  let inFlight = false;
  const tick = async () => {
    if (inFlight || !$("duelCanvas")) return;
    inFlight = true;
    try {
      const vals = await invoke("cmd_probe_duel_round", { rows: list, settings: collectSettings() });
      vals.forEach(([ms], i) => { series[i].push(ms); if (series[i].length > 40) series[i].shift(); });
      const c = $("duelCanvas"); if (!c) return;
      const ctx = c.getContext("2d"); const w = c.width, h = c.height;
      ctx.clearRect(0, 0, w, h);
      const allV = series.flat().filter(v => v != null);
      const ymax = Math.max(100, ...(allV.length ? allV : [120])) * 1.2;
      series.forEach((ser, si) => {
        ctx.strokeStyle = cols[si]; ctx.lineWidth = 2.4; ctx.beginPath();
        let started = false;
        ser.forEach((v, idx) => {
          const x = 40 + (idx / Math.max(1, ser.length - 1)) * (w - 60);
          if (v == null) { started = false; ctx.fillStyle = cssVar("--red"); ctx.fillRect(x - 3, h - 18, 6, 6); }
          else { const y = h - 20 - (v / ymax) * (h - 38); started ? ctx.lineTo(x, y) : ctx.moveTo(x, y); started = true; }
        });
        ctx.stroke();
      });
      const leg = list.map((r, i) => {
        const valid = series[i].filter(v => v != null);
        const avg = valid.length ? (valid.reduce((a, b) => a + b, 0) / valid.length).toFixed(1) : "-";
        const cur = series[i][series[i].length - 1];
        return `[${i + 1}] ${r.name.slice(0, 26).padEnd(26)} wg:${String(r.port).padEnd(5)} | Now: ${cur != null ? cur.toFixed(0) + "ms" : "DROP"} | Avg: ${avg}ms | Loss: ${Math.round(((series[i].length - valid.length) / Math.max(1, series[i].length)) * 100)}%`;
      }).join("\n");
      if ($("duelLegend")) $("duelLegend").textContent = leg;
    } catch {} finally { inFlight = false; }
  };
  tick();
  S.duelTimer = setInterval(tick, 1000);
}

function openSoakModal(row) {
  if (!row) return toast("Select a server first.", "warn");
  openModal(`
    <div class="sec-title">30s CONTINUOUS SOAK TEST — ${escHtml(row.name)} (wg:${row.port})</div>
    <div class="prog-wrap"><div class="prog-fill" id="soakProg"></div></div>
    <div class="mono" id="soakStats" style="font-size:12px; color:var(--accent);">Starting 30s cryptographic probe...</div>
    <pre class="out-box" id="soakLog" style="max-height:220px;"></pre>
    <div class="row"><button class="btn blue" id="btnSoakCsv">Export CSV</button><div class="spacer"></div><button class="btn primary" onclick="closeModal()">Stop / Close</button></div>
  `);
  const samples = [];
  let i = 0, inFlight = false;
  $("btnSoakCsv").onclick = async () => {
    const csv = "sec,rtt_ms,status\n" + samples.map(s => `${s.i},${s.ms ?? ""},${s.st}`).join("\n");
    try { toast(await invoke("cmd_save_text_dialog", { defaultName: "wg_soak_test.csv", content: csv }), "accent"); } catch {}
  };
  const step = async () => {
    if (i >= 30 || !$("soakLog")) { clearInterval(S.soakTimer); return; }
    if (inFlight) return;
    inFlight = true;
    try {
      i++;
      const [[ms, st]] = await invoke("cmd_probe_duel_round", { rows: [row], settings: collectSettings() });
      samples.push({ i, ms, st });
      if ($("soakProg")) $("soakProg").style.width = `${(i / 30) * 100}%`;
      if ($("soakLog")) { $("soakLog").textContent += `Probe ${String(i).padStart(2, "0")}/30 | ${ms != null ? ms.toFixed(1).padStart(6) + " ms" : "  DROP  "} | ${st}\n`; $("soakLog").scrollTop = 99999; }
      const valid = samples.filter(s => s.ms != null).map(s => s.ms);
      const avail = ((valid.length / samples.length) * 100).toFixed(1);
      const avg = valid.length ? (valid.reduce((a, b) => a + b, 0) / valid.length).toFixed(1) : "-";
      if ($("soakStats")) $("soakStats").textContent = `Avail: ${avail}% | Avg: ${avg}ms | Samples: ${samples.length}/30`;
    } catch {} finally { inFlight = false; }
  };
  step();
  S.soakTimer = setInterval(step, 1000);
}

function openUniversalConverterModal(initText = "") {
  openModal(`
    <div class="sec-title">UNIVERSAL WIREGUARD FORMAT CONVERTER HUB</div>
    <textarea id="cvtIn" rows="5" placeholder="Paste .conf, wireguard:// URI, or messy Telegram post..."></textarea>
    <div class="row">
      <select id="cvtFmt" style="flex:1;">
        <option value="conf">WireGuard / AmneziaWG (.conf)</option>
        <option value="uri">wireguard:// URI</option>
        <option value="amnezia">AmneziaVPN (vpn://)</option>
        <option value="hiddify">Hiddify Next JSON</option>
        <option value="nekobox">NekoBox / v2rayNG</option>
        <option value="singbox">Sing-box JSON</option>
        <option value="mihomo">Clash / Mihomo YAML</option>
        <option value="xray">Xray / v2rayN JSON</option>
        <option value="router">MikroTik / OpenWrt</option>
        <option value="pub">Derive PublicKey from PrivateKey</option>
      </select>
      <button class="btn primary" id="btnDoCvt">⚡ Convert</button>
      <button class="btn" onclick="copyText($('cvtOut').textContent, true)">Copy</button>
    </div>
    <pre class="out-box" id="cvtOut" style="min-height:160px;"></pre>
    <div class="row"><div class="spacer"></div><button class="btn" onclick="closeModal()">Close</button></div>
  `);
  if (initText) $("cvtIn").value = initText;
  $("btnDoCvt").onclick = async () => {
    const raw = $("cvtIn").value.trim(), fmt = $("cvtFmt").value;
    if (fmt === "pub") {
      try {
        let pk = raw;
        const m = raw.match(/privatekey\s*=\s*([^\s]+)/i);
        if (m) pk = m[1];
        $("cvtOut").textContent = `Derived PublicKey: ${await invoke("cmd_derive_pubkey", { privkey: pk })}`;
      } catch (e) { $("cvtOut").textContent = String(e); }
      return;
    }
    try {
      const imp = await invoke("cmd_import_clipboard", { text: raw });
      const srv = imp.servers[0];
      const fakeRow = { id: `${srv.ip}:${srv.default_port || 51820}`, score: 90, rank_grade: "CVT", mos: 4.0, gaming_badge: "", crypto_status: "VERIFIED", trust_pct: 0, ping_ms: 0, avg_ms: 0, p50_ms: 0, p95_ms: 0, p99_ms: 0, jitter_ms: 0, loss_pct: 0, burst_loss: 0, tested: false, port: srv.default_port || 51820, name: srv.name, location: srv.location, country: srv.country, ip: srv.ip, favorite: false, blacklisted: false, awg_used: false, extra_open_ports: 0, server: srv };
      const ex = await invoke("cmd_build_exports", { row: fakeRow, rows: [fakeRow], settings: collectSettings(), useWarpMultihop: false });
      $("cvtOut").textContent = ex[fmt] || "Conversion unavailable";
    } catch (e) { $("cvtOut").textContent = String(e); }
  };
}

function openCommandPalette() {
  const cmds = [
    ["Start / Stop Full Scan", "Scanner", () => runScan("full")],
    ["3s Favorites Quick-Check", "Scanner", () => runScan("favs")],
    ["Discover 36 Open Ports", "Scanner", () => runScan("discover18")],
    ["⚡ Auto-Optimize ISP Wizard", "Wizard", runAutoIspWizard],
    ["Run DPI Fingerprint Analyzer", "Anti-DPI", () => { switchPage(1); $("btnRunDpi").click(); }],
    ["Run 10s Speed Curve (Throttling Trap)", "Anti-DPI", () => { switchPage(1); $("btnSpeedCurve").click(); }],
    ["AI / Gaming / Social / Dev Matrix", "Verify", () => { switchPage(1); $("btnReadiness").click(); }],
    ["Benchmark Anti-Sanction DNS", "DNS", () => { switchPage(2); $("btnBenchSanction").click(); }],
    ["Register Free Cloudflare WARP", "WARP", () => { switchPage(3); $("btnRegWarp").click(); }],
    ["Open Universal Converter Hub", "Tools", () => openUniversalConverterModal("")],
    ["Generate Share Card PNG", "Share", () => openShareCard(getSelectedRow())],
    ["Generate Multi-QR Sheet PNG", "Share", openMultiQrGrid],
    ["Generate ISP Daily Report PNG", "Share", openIspReportModal],
    ["Toggle Privacy Mode (Ctrl+P)", "Privacy", togglePrivacyMode],
    ["Emergency Panic Disconnect (Shift+Esc)", "Security", panicDisconnect],
    ["Switch Persian (FA) / English (EN)", "UI", () => { applyLanguage(S.settings.language === "FA" ? "EN" : "FA"); saveSettingsNow(true); }],
    ["⚡ Smart Connect (Scan + Auto-Connect)", "Scanner", runSmartConnect],
    ["🚀 Real In-Tunnel Speed Benchmark (Top 3)", "Scanner", runTunnelBenchmarkTop3],
    ["📈 Per-Server Historical Ping Chart", "History", () => openServerHistoryModal(getSelectedRow())],
    ["📌 Toggle Always-On-Top Mini Widget", "UI", () => invoke("cmd_toggle_mini_widget").catch(e => toast(String(e), "error"))],
    ["🧹 Dead Config Cleaner / Alive ZIP", "Tools", openConfigCleanerModal],
    ["💉 Clean IP Injector", "Tools", openCleanIpInjectorModal],
    ["↻ Check for GitHub Updates", "App", () => checkUpdates(false)],
    ["? Open Quick Start Guide (FA / EN)", "Help", openOnboardingModal],
    ["Developer Profile (Alireza Derakhshani)", "Creator", openDeveloperProfileModal],
    ...["Cyber Matrix", "Ocean Neon", "Amethyst Pulse", "Solar Amber", "Crimson Ops", "Arctic Light"].map(t => [`Theme: ${t}`, "Appearance", () => { applyTheme(t); saveSettingsNow(true); }])
  ];
  openModal(`
    <div class="sec-title">COMMAND PALETTE (Ctrl+K)</div>
    <input type="text" id="palInput" placeholder="Type to search any tool or theme..." autofocus />
    <div id="palList" style="max-height:300px; overflow:auto; display:flex; flex-direction:column; gap:3px;"></div>
  `);
  const renderList = q => {
    const list = $("palList"); list.innerHTML = "";
    cmds.filter(([n, c]) => (n + " " + c).toLowerCase().includes(q.toLowerCase())).forEach(([n, c, fn]) => {
      const b = document.createElement("button");
      b.className = "btn"; b.style.justifyContent = "space-between";
      b.innerHTML = `<span>${n}</span><span class="c-mut">${c}</span>`;
      b.onclick = () => { closeModal(); fn(); };
      list.appendChild(b);
    });
  };
  renderList("");
  $("palInput").oninput = ev => renderList(ev.target.value);
  $("palInput").focus();
}

function showContextMenu(x, y, row) {
  const m = $("ctxMenu");
  const isFav = (S.settings.favorites || []).includes(row.ip);
  const items = [
    ["Connect / Hot-Swap Now", () => connectRow(row)],
    ["Show Mobile QR Code", () => showQrModal(row)],
    ["Share Card PNG (Telegram)", () => openShareCard(row)],
    ["Copy Full .conf", async () => { const e = await invoke("cmd_build_exports", { row, rows: [row], settings: collectSettings(), useWarpMultihop: false }); copyText(e.conf, true); }],
    ["Copy wireguard:// URI", async () => { const e = await invoke("cmd_build_exports", { row, rows: [row], settings: collectSettings(), useWarpMultihop: false }); copyText(e.uri, true); }],
    null,
    ["Live Parallel Duel Chart", () => openLiveDuelModal([row])],
    ["30s Continuous Soak Test", () => openSoakModal(row)],
    ["📈 Per-Server History Chart", () => openServerHistoryModal(row)],
    ["🚀 Benchmark Top 3 Tunnels (Admin)", runTunnelBenchmarkTop3],
    ["Single-Server 64-Port Matrix", () => runScan("matrix32", { target_row: row })],
    ["Hunt Neighbor /24 IPs", () => runScan("neighbor24", { target_row: row })],
    ["Visual Route Hop Bottleneck Chart", () => openVisualTraceroute(row)],
    ["Config Diff (Select 2 Rows)", openConfigDiff],
    null,
    ["Add / Edit Server Note...", () => {
      const cur = (S.settings.server_notes || {})[row.ip] || "";
      const txt = prompt(`Custom note for ${row.name} (${row.ip}):`, cur);
      if (txt !== null) {
        S.settings.server_notes = S.settings.server_notes || {};
        if (txt.trim()) S.settings.server_notes[row.ip] = txt.trim().slice(0, 80); else delete S.settings.server_notes[row.ip];
        saveSettingsNow(true); renderResultsTable();
      }
    }],
    [isFav ? "Unpin Favorite ★" : "Pin to Favorites ★", () => {
      const f = S.settings.favorites || [];
      S.settings.favorites = isFav ? f.filter(i => i !== row.ip) : [...f, row.ip];
      saveSettingsNow(true); renderResultsTable();
    }],
    ["Push to MikroTik Router", () => pushMikrotik(row)],
    ["Copy Endpoint (IP:Port)", () => copyText(`${row.ip}:${row.port}`)]
  ];
  m.innerHTML = "";
  items.forEach(it => {
    if (!it) { const s = document.createElement("div"); s.className = "ctx-sep"; m.appendChild(s); return; }
    const d = document.createElement("div"); d.className = "ctx-item"; d.textContent = it[0];
    d.onclick = () => { m.classList.remove("open"); it[1](); };
    m.appendChild(d);
  });
  m.style.left = `${Math.min(x, window.innerWidth - 230)}px`;
  m.style.top = `${Math.min(y, window.innerHeight - 360)}px`;
  m.classList.add("open");
}
document.addEventListener("click", () => $("ctxMenu").classList.remove("open"));

async function openConfigDiff() {
  const rows = getSelectedRows();
  if (rows.length < 2) return toast("Ctrl+Click to select 2 servers for Config Diff!", "warn");
  const cfg = collectSettings();
  const ea = await invoke("cmd_build_exports", { row: rows[0], rows: [rows[0]], settings: cfg, useWarpMultihop: false });
  const eb = await invoke("cmd_build_exports", { row: rows[1], rows: [rows[1]], settings: cfg, useWarpMultihop: false });
  const diff = await invoke("cmd_compute_diff", { a: ea.conf, b: eb.conf, labelA: rows[0].name, labelB: rows[1].name });
  openModal(`<div class="sec-title">CONFIG DIFF: ${escHtml(rows[0].name)} ↔ ${escHtml(rows[1].name)}</div><pre class="out-box" style="max-height:60vh;">${escHtml(diff)}</pre><div class="row"><div class="spacer"></div><button class="btn primary" onclick="closeModal()">Close</button></div>`);
}

async function refreshExports() {
  if (!S.displayedRows.length) return;
  try {
    S.exportMap = await invoke("cmd_build_exports", {
      row: getSelectedRow(), rows: S.displayedRows, settings: collectSettings(), useWarpMultihop: $("chkMultiHop").checked
    });
    $("outExport").textContent = S.exportMap[S.activeExpTab] || "";
  } catch {}
}

async function pushMikrotik(row) {
  const r = row || getSelectedRow();
  if (!r) return toast("Select a server first.", "warn");
  try { toast(await invoke("cmd_push_mikrotik", { row: r, settings: collectSettings() }), "accent"); }
  catch (e) { toast(String(e), "error"); }
}

async function openServerHistoryModal(row) {
  if (!row) return toast("Select a server first.", "warn");
  try {
    const rep = await invoke("cmd_get_server_history", { ip: row.ip, name: row.name });
    const badge = rep.consistent_stable
      ? `<span style="padding:2px 8px; border-radius:99px; background:var(--accent); color:#02120b; font-weight:800; font-size:11px;">💎 CONSISTENTLY STABLE</span>`
      : `<span class="c-mut" style="font-size:11px;">Need 3+ low-loss scans for 💎 badge</span>`;
    openModal(`
      <div class="row">
        <div class="sec-title" style="margin:0;">📈 SERVER HISTORY — ${escHtml(rep.name)} (${escHtml(rep.ip)})</div>
        <div class="spacer"></div>
        ${badge}
      </div>
      <div class="mono c-mut" style="font-size:12px;">Appearances in Top 5: <b>${rep.appearances}</b> &nbsp;|&nbsp; Avg Ping: <b>${rep.avg_ping_ms} ms</b> &nbsp;|&nbsp; Avg Loss: <b>${rep.avg_loss_pct}%</b></div>
      <canvas id="srvHistCanvas" width="740" height="230" style="width:100%; border-radius:8px; background:var(--bg); border:1px solid var(--border);"></canvas>
      <pre class="out-box" style="max-height:130px;">${rep.points.length
        ? escHtml(rep.points.map(p => `${p.timestamp} | ${p.isp.padEnd(14)} | wg:${String(p.port).padEnd(5)} | ${Math.round(p.ping_ms)}ms (avg ${Math.round(p.avg_ms)}ms) | Loss ${p.loss_pct}% | ${p.grade}`).join("\n"))
        : "No historical Top-5 entries recorded for this IP yet. Run more scans over time to track stability trends!"}</pre>
      <div class="row"><div class="spacer"></div><button class="btn primary" onclick="closeModal()">Close</button></div>
    `);
    const c = $("srvHistCanvas");
    if (c && rep.points.length) {
      const ctx = c.getContext("2d");
      const w = c.width, h = c.height;
      ctx.fillStyle = cssVar("--bg"); ctx.fillRect(0, 0, w, h);
      const maxMs = Math.max(100, ...rep.points.map(p => p.ping_ms)) * 1.18;
      ctx.strokeStyle = cssVar("--border"); ctx.lineWidth = 1;
      for (let g = 0; g <= 4; g++) {
        const y = 22 + (g / 4) * (h - 48);
        ctx.beginPath(); ctx.moveTo(46, y); ctx.lineTo(w - 18, y); ctx.stroke();
        ctx.fillStyle = cssVar("--muted"); ctx.font = "11px Consolas, monospace";
        ctx.fillText(`${Math.round(maxMs * (1 - g / 4))}ms`, 6, y + 4);
      }
      ctx.strokeStyle = cssVar("--accent"); ctx.lineWidth = 2.5; ctx.beginPath();
      rep.points.forEach((p, idx) => {
        const x = rep.points.length === 1 ? w / 2 : 54 + (idx / (rep.points.length - 1)) * (w - 80);
        const y = h - 26 - (p.ping_ms / maxMs) * (h - 48);
        idx === 0 ? ctx.moveTo(x, y) : ctx.lineTo(x, y);
      });
      ctx.stroke();
      rep.points.forEach((p, idx) => {
        const x = rep.points.length === 1 ? w / 2 : 54 + (idx / (rep.points.length - 1)) * (w - 80);
        const y = h - 26 - (p.ping_ms / maxMs) * (h - 48);
        ctx.fillStyle = p.loss_pct > 10 ? cssVar("--red") : cssVar("--blue");
        ctx.beginPath(); ctx.arc(x, y, 4.5, 0, Math.PI * 2); ctx.fill();
      });
    }
  } catch (e) { toast(String(e), "error"); }
}

async function runTunnelBenchmarkTop3() {
  if (!S.displayedRows.length) return toast("Run a scan first.", "warn");
  const top3 = S.displayedRows.filter(r => !r.blacklisted && r.crypto_status !== "SPOOFED").slice(0, 3);
  if (!top3.length) return toast("No valid servers to benchmark.", "warn");
  openModal(`
    <div class="sec-title">🚀 REAL IN-TUNNEL SPEED BENCHMARK (TOP ${top3.length} SERVERS)</div>
    <div class="mono c-mut" id="bench3Status" style="font-size:12px;">Connecting each server via WireGuard tunnel &amp; measuring live Download / Upload Mbps...</div>
    <pre class="out-box" id="bench3Out" style="min-height:150px;">Starting sequential tunnel benchmark (requires Administrator + WireGuard installed)...</pre>
    <div class="row">
      <button class="btn primary" id="btnBench3Connect" disabled>⚡ Connect #1 Fastest</button>
      <div class="spacer"></div>
      <button class="btn" onclick="closeModal()">Close</button>
    </div>
  `);
  try {
    const res = await invoke("cmd_benchmark_top3_tunnels", { rows: top3, settings: collectSettings() });
    if ($("bench3Status")) $("bench3Status").textContent = `Benchmark complete — ranked by real in-tunnel throughput!`;
    if ($("bench3Out")) {
      $("bench3Out").textContent = "RANK | SERVER                     | PORT   | DL Mbps | UL Mbps | COLO | STATUS\n"
        + "-----+----------------------------+--------+---------+---------+------+-----------------\n"
        + res.map((r, i) => `#${i + 1}   | ${r.name.slice(0, 26).padEnd(26)} | ${String(r.port).padEnd(6)} | ${String(r.dl_mbps.toFixed(1)).padStart(7)} | ${String(r.ul_mbps.toFixed(1)).padStart(7)} | ${r.colo.padEnd(4)} | ${r.note}`).join("\n");
    }
    const winner = res.find(r => r.handshake_ok && r.dl_mbps > 0);
    if (winner && $("btnBench3Connect")) {
      const winRow = top3.find(x => x.id === winner.id);
      if (winRow) {
        $("btnBench3Connect").disabled = false;
        $("btnBench3Connect").onclick = () => { closeModal(); connectRow(winRow); };
      }
    }
  } catch (e) {
    if ($("bench3Status")) $("bench3Status").textContent = "Benchmark blocked / failed:";
    if ($("bench3Out")) $("bench3Out").textContent = String(e);
  }
}

async function refreshHistoryUI() {
  const [hist, adv] = await invoke("cmd_get_history");
  S.history = hist;
  $("outIspAdvisor").textContent = adv;
  drawHeatmap(hist);
  const tb = $("tbodyHist"); tb.innerHTML = "";
  hist.slice(0, 120).forEach(h => {
    const top = h.top5?.[0];
    const bs = top ? `[${top.grade}] ${Math.round(top.ping_ms)}ms wg:${top.port} ${top.name}` : "No replies";
    const tr = document.createElement("tr");
    tr.innerHTML = `<td>${escHtml(h.timestamp)}</td><td>${escHtml(h.isp)}</td><td>${h.elapsed_s}s</td><td>${h.answered_combos}/${h.total_combos}</td><td>${h.reachable_locations}</td><td class="left">${escHtml(bs)}</td>`;
    tb.appendChild(tr);
  });
  try {
    const cips = await invoke("cmd_get_consistent_ips");
    S.consistentIps = new Set(cips || []);
    if (S.lastScan?.rows) renderResultsTable();
  } catch {}
  try {
    const mat = await invoke("cmd_get_isp_matrix");
    const th = $("theadIspMat"), tbody = $("tbodyIspMat");
    if (th && tbody) {
      if (!mat.isps?.length || !mat.rows?.length) {
        th.innerHTML = `<tr><th>Server</th><th>Best ISP</th></tr>`;
        tbody.innerHTML = `<tr><td colspan="2" class="c-mut">Run scans on 2+ ISPs to compare servers side-by-side.</td></tr>`;
      } else {
        const isps = mat.isps.slice(0, 6);
        th.innerHTML = `<tr><th class="left">Server</th><th>Best ISP</th>${isps.map(i => `<th>${escHtml(i)}</th>`).join("")}</tr>`;
        tbody.innerHTML = "";
        mat.rows.slice(0, 25).forEach(r => {
          const tr = document.createElement("tr");
          const tds = isps.map(isp => {
            const c = r.cells?.[isp];
            if (!c) return `<td class="c-mut">—</td>`;
            const isBest = isp === r.best_isp;
            return `<td class="${isBest ? "c-acc" : ""}">${Math.round(c.avg_ms)}ms <span class="c-mut">:${c.best_port}</span></td>`;
          }).join("");
          tr.innerHTML = `<td class="left">${escHtml(r.name)}</td><td class="c-acc"><b>${escHtml(r.best_isp)}</b></td>${tds}`;
          tbody.appendChild(tr);
        });
      }
    }
  } catch {}
}

async function runAutoIspWizard() {
  setStatus("⚡ Auto-ISP Wizard: Detecting ISP, DPI Fingerprint & Optimal MTU...", "var(--yellow)");
  try {
    const isp = await invoke("cmd_detect_isp");
    $("selIsp").value = isp.isp;
    const dpi = await invoke("cmd_run_dpi", { settings: collectSettings() });
    const mtu = dpi.auto_fix?.mtu_value || String((await invoke("cmd_detect_mtu"))[0]);
    $("selMtu").value = String(mtu);
    if (dpi.auto_fix) {
      if (dpi.auto_fix.preset) $("selPreset").value = dpi.auto_fix.preset;
      if (dpi.auto_fix.awg_enabled) $("chkAwg").checked = true;
      if (dpi.auto_fix.stealth_pacing) $("chkStealthPacing").checked = true;
    }
    await saveSettingsNow(true);
    toast(`Wizard: ${isp.isp} | MTU ${mtu} | ${dpi.verdict}`, "accent");
    runScan("full");
  } catch (e) {
    toast(String(e), "error");
    setStatus(`Wizard error: ${e}`, "var(--red)");
  }
}

function togglePrivacyMode() {
  S.settings.privacy_mode = !S.settings.privacy_mode;
  applyPrivacyVisuals();
  saveSettingsNow(true);
  toast(S.settings.privacy_mode ? "Privacy / Streamer Mode ON" : "Privacy Mode OFF", "info");
}

async function panicDisconnect() {
  await invoke("cmd_stop_scan");
  await disconnectTunnel();
  navigator.clipboard.writeText("").catch(() => {});
  appWin.hide();
}

function switchPage(idx) {
  document.querySelectorAll(".page").forEach((p, i) => p.classList.toggle("active", i === idx));
  document.querySelectorAll(".nav-btn").forEach((b, i) => b.classList.toggle("active", i === idx));
  if (idx === 5) { drawWorldMap(S.lastScan?.rows || []); drawHeatmap(S.history); }
}

// =========================================================================
// Wire All Events & Boot
// =========================================================================
async function boot() {
  // Inject razor-sharp vector SVG icons into Titlebar & Sidebar
  $("btnTitleTG").innerHTML = SVG_ICONS.telegram;
  $("btnTitleIG").innerHTML = SVG_ICONS.instagram;
  $("btnTitleGH").innerHTML = SVG_ICONS.github;
  $("btnSbTG").innerHTML = `${SVG_ICONS.telegram}<span>TG</span>`;
  $("btnSbIG").innerHTML = `${SVG_ICONS.instagram}<span>IG</span>`;
  $("btnSbGH").innerHTML = `${SVG_ICONS.github}<span>GH</span>`;

  S.boot = await invoke("cmd_get_boot_state");
  $("lblAppTitle").textContent = `${S.boot.app_name.toUpperCase()} v${S.boot.app_version}`;
  $("lblSbVersion").textContent = `QUANTUM APEX • RUST v${S.boot.app_version}`;
  populateSettingsUI(S.boot.settings);
  S.history = S.boot.history;
  $("outIspAdvisor").textContent = S.boot.isp_advisor;
  $("lblZeroClutterInfo").textContent = `Zero-Clutter Storage: Data=${S.boot.data_dir} | Temp=${S.boot.temp_dir}`;

  if (S.boot.is_admin) {
    $("btnAdmin").textContent = "★ ADMIN • HOT-SWAP READY";
    $("btnAdmin").className = "btn sm";
    $("btnAdmin").disabled = true;
  }

  // Titlebar + Developer links
  $("btnWinMin").onclick = () => appWin.minimize();
  $("btnWinMax").onclick = () => appWin.toggleMaximize();
  $("btnWinClose").onclick = () => S.settings.minimize_to_tray ? appWin.hide() : appWin.close();
  $("btnCreatorPill").onclick = openDeveloperProfileModal;
  $("btnDevCardHead").onclick = openDeveloperProfileModal;
  $("btnTitleTG").onclick = $("btnSbTG").onclick = () => openUrl(S.boot.creator_url);
  $("btnTitleIG").onclick = $("btnSbIG").onclick = () => openUrl(S.boot.creator_ig_url);
  $("btnTitleGH").onclick = $("btnSbGH").onclick = () => openUrl(S.boot.creator_gh_url);
  $("btnPrivacy").onclick = togglePrivacyMode;
  $("btnGuide").onclick = openOnboardingModal;
  $("btnMiniWidget").onclick = async () => {
    try {
      const opened = await invoke("cmd_toggle_mini_widget");
      toast(opened ? "Mini Floating Widget opened (Always-On-Top)!" : "Mini Widget closed.", "info");
    } catch (e) { toast(String(e), "error"); }
  };
  $("btnPanic").onclick = panicDisconnect;
  $("btnUpdateDismiss").onclick = () => $("updateBanner").classList.remove("open");
  $("btnUpdateNow").onclick = async () => {
    if (!PENDING_UPDATE) return;
    $("btnUpdateNow").disabled = true;
    $("lblUpdateText").textContent = "Downloading & verifying SHA-256 checksum...";
    try {
      const msg = await invoke("cmd_apply_update", {
        downloadUrl: PENDING_UPDATE.download_url,
        sha256Url: PENDING_UPDATE.sha256_url,
        assetName: PENDING_UPDATE.asset_name
      });
      toast(msg, "accent");
    } catch (e) {
      toast(String(e), "error");
      $("btnUpdateNow").disabled = false;
    }
  };
  $("btnLang").onclick = () => { applyLanguage(S.settings.language === "FA" ? "EN" : "FA"); saveSettingsNow(true); };
  $("btnPalette").onclick = openCommandPalette;
  $("btnAdmin").onclick = () => invoke("cmd_elevate_admin");

  document.querySelectorAll(".nav-btn").forEach(b => b.onclick = () => switchPage(Number(b.dataset.page)));

  // Top Bar Actions
  $("btnBrowseFolder").onclick = async () => {
    const p = await invoke("cmd_pick_source", { kind: "folder" });
    if (p) { S.settings.profiles[S.settings.active_profile] = p; await saveSettingsNow(true); await loadActiveProfileSource(); }
  };
  $("btnBrowseZip").onclick = async () => {
    const p = await invoke("cmd_pick_source", { kind: "file" });
    if (p) { S.settings.profiles[S.settings.active_profile] = p; await saveSettingsNow(true); await loadActiveProfileSource(); }
  };
  $("btnMergeSrc").onclick = async () => {
    const p = await invoke("cmd_pick_source", { kind: "file" });
    if (!p) return;
    try { const r = await invoke("cmd_merge_source", { path: p }); $("lblSource").textContent = `| ${r.description}`; toast(r.description, "accent"); } catch (e) { toast(String(e), "warn"); }
  };
  $("btnAddProf").onclick = () => {
    const name = prompt("New Profile Name (e.g. Windscribe, WARP, Personal):");
    if (!name || !name.trim()) return;
    S.settings.profiles[name.trim()] = S.boot.data_dir;
    S.settings.active_profile = name.trim();
    populateSettingsUI(S.settings); saveSettingsNow(true);
  };
  $("selProfile").onchange = () => { S.settings.active_profile = $("selProfile").value; saveSettingsNow(true); loadActiveProfileSource(); };
  $("selIsp").onchange = () => {
    const p = (S.settings.per_isp_profiles || {})[$("selIsp").value];
    if (p) {
      $("edPorts").value = p.ports.join(","); $("selMtu").value = p.mtu_value;
      $("chkAwg").checked = p.awg_enabled; $("selPreset").value = p.preset;
      refreshAwgStealth(); logConsole("ISP", `Auto-loaded saved profile for ${$("selIsp").value}`);
    }
  };
  $("btnPaste").onclick = async () => {
    const txt = await navigator.clipboard.readText().catch(() => "");
    if (!txt.trim()) return toast("Clipboard is empty.", "warn");
    try {
      const r = await invoke("cmd_import_clipboard", { text: txt });
      $("lblSource").textContent = `| ${r.description}`;
      $("lblSource").style.color = "var(--accent)";
      toast(`Imported ${r.servers.length} server(s) from clipboard!`, "accent");
    } catch (e) { toast(String(e), "error"); }
  };
  $("btnAutoIsp").onclick = async () => {
    const info = await invoke("cmd_detect_isp");
    $("selIsp").value = info.isp; saveSettingsNow(true);
    toast(`Detected ISP: ${info.isp} (${info.ip})`, "accent");
  };
  $("btnWizard").onclick = runAutoIspWizard;
  $("btnFavs").onclick = () => runScan("favs");
  $("btnSmartConnect").onclick = runSmartConnect;
  $("btnScan").onclick = () => runScan("full");
  $("btnPause").onclick = async () => { S.isPaused = await invoke("cmd_toggle_pause_scan"); syncScanButtons(); };
  $("btnDisc18").onclick = () => runScan("discover18");

  // Telemetry & Kill-Switch
  $("btnConsole").onclick = () => $("consoleDrawer").classList.toggle("open");
  $("btnNextSrv").onclick = connectNextServer;
  $("btnDisconnect").onclick = disconnectTunnel;
  $("btnKillSwitch").onclick = async () => {
    if (S.killswitchArmed) {
      await invoke("cmd_toggle_killswitch", { arm: false, endpointIp: "", endpointPort: 0 });
      S.killswitchArmed = false; syncKillSwitchBtn(); toast("Firewall Kill-Switch Disarmed.", "info");
    } else {
      if (!S.connectedRow) return toast("Connect to a server first before arming Kill-Switch.", "warn");
      try {
        const msg = await invoke("cmd_toggle_killswitch", { arm: true, endpointIp: S.connectedRow.ip, endpointPort: S.connectedRow.port });
        S.killswitchArmed = true; syncKillSwitchBtn(); toast(msg, "accent");
      } catch (e) { toast(String(e), "error"); }
    }
  };

  // Tactical Scenarios, Port Packs & Re-Rank Pills
  $("selPortPack").onchange = () => {
    const k = $("selPortPack").value;
    if (!k || !PORT_PACKS[k]) return;
    $("edPorts").value = PORT_PACKS[k];
    const cnt = parsePortsInput(PORT_PACKS[k]).length;
    saveSettingsNow(true);
    toast(`Loaded Port Pack (${cnt} ports)!`, "accent");
    $("selPortPack").value = "";
  };
  $("btnLoadWarpAllPorts").onclick = () => {
    $("edCidrPorts").value = PORT_PACKS.warp54;
    toast("Loaded all 54 official Cloudflare WARP ports!", "accent");
  };
  $("selTactical").onchange = () => {
    const sc = TACTICAL_SCENARIOS[$("selTactical").value];
    if (!sc) return;
    $("selPreset").value = sc.preset; $("selMtu").value = sc.mtu; $("set_rate_pps").value = sc.rate;
    $("chkFastSkip").checked = sc.fast_skip; $("chkStealthPacing").checked = sc.stealth;
    $("chkAwg").checked = sc.awg; $("edPorts").value = sc.ports;
    if (sc.i1) $("awg_I1").value = sc.i1;
    refreshAwgStealth(); toast(`Applied Scenario: ${$("selTactical").value}`, "accent");
  };
  document.querySelectorAll("[data-rerank]").forEach(b => b.onclick = () => {
    S.rerank = b.dataset.rerank; S.sortCol = null;
    document.querySelectorAll("[data-rerank]").forEach(x => x.classList.toggle("active", x === b));
    renderResultsTable();
  });
  document.querySelectorAll("#tblRes thead th").forEach(th => th.onclick = () => {
    const col = th.dataset.sort; if (!col || col === "idx") return;
    S.sortAsc = S.sortCol === col ? !S.sortAsc : false;
    S.sortCol = col; renderResultsTable();
  });
  $("edSearch").oninput = renderResultsTable;
  $("selViewFilter").onchange = renderResultsTable;
  $("chkBestPortIp").onchange = renderResultsTable;

  // Scanner Action Buttons
  $("btnActConn").onclick = () => connectRow(getSelectedRow());
  $("btnActQr").onclick = () => showQrModal(getSelectedRow());
  $("btnActMultiQr").onclick = openMultiQrGrid;
  $("btnActCard").onclick = () => openShareCard(getSelectedRow());
  $("btnActTgPost").onclick = async () => {
    try {
      const txt = await invoke("cmd_build_telegram_summary", { ispName: S.settings.isp_name, lang: S.settings.language });
      copyText(txt, false);
    } catch (e) { toast(String(e), "warn"); }
  };
  $("btnActClean").onclick = openConfigCleanerModal;
  $("btnActInject").onclick = openCleanIpInjectorModal;
  $("btnActIspRep").onclick = openIspReportModal;
  $("btnActUri").onclick = async () => {
    const r = getSelectedRow(); if (!r) return;
    const ex = await invoke("cmd_build_exports", { row: r, rows: [r], settings: collectSettings(), useWarpMultihop: false });
    copyText(ex.uri, true);
  };
  $("btnActWifi").onclick = async () => {
    if (!S.displayedRows.length) return toast("Run a scan first.", "warn");
    try {
      const [url, qr] = await invoke("cmd_wifi_share_zip", { rows: S.displayedRows, settings: collectSettings() });
      const c = document.createElement("canvas"); c.width = 340; c.height = 340;
      paintQrOnCanvas(c.getContext("2d"), qr, 0, 0, 340);
      showCanvasPngModal(`Secure 60s Tokenized Wi-Fi Share — ${url}`, c, "wg_wifi_share_qr.png");
    } catch (e) { toast(String(e), "error"); }
  };
  $("btnActDuel").onclick = () => openLiveDuelModal(getSelectedRows());
  $("btnActSoak").onclick = () => openSoakModal(getSelectedRow());
  $("btnActSrvHist").onclick = () => openServerHistoryModal(getSelectedRow());
  $("btnActBench3").onclick = runTunnelBenchmarkTop3;
  $("btnActBundle").onclick = async () => {
    if (!S.displayedRows.length) return toast("Run a scan first.", "warn");
    try { toast(await invoke("cmd_export_pack", { kind: "bundle", rows: S.displayedRows, settings: collectSettings(), useWarpMultihop: $("chkMultiHop").checked }), "accent"); } catch {}
  };
  $("btnActCsv").onclick = async () => {
    if (!S.displayedRows.length) return toast("Run a scan first.", "warn");
    try { toast(await invoke("cmd_export_pack", { kind: "csv", rows: S.displayedRows, settings: collectSettings(), useWarpMultihop: false }), "accent"); } catch {}
  };
  $("btnActPush").onclick = () => pushMikrotik(getSelectedRow());
  $("btnQuickDpi").onclick = () => { switchPage(1); $("btnRunDpi").click(); };
  $("btnQuickMtu").onclick = () => { switchPage(1); $("btnMtu").click(); };

  $("btnGeoIp").onclick = async () => {
    if (!S.displayedRows.length) return toast("Run a scan first.", "warn");
    const geo = await invoke("cmd_geoip_batch", { ips: S.displayedRows.slice(0, 60).map(r => r.ip) });
    for (const r of S.lastScan.rows) {
      const g = geo[r.ip];
      if (g && !r.name.includes(g.country_code)) { r.name = `${r.name} • ${g.label}`; r.country = g.country; }
    }
    renderResultsTable(); toast(`GeoIP/ASN enriched ${Object.keys(geo).length} IPs!`, "accent");
  };
  $("btnVerify5").onclick = async () => {
    if (!S.displayedRows.length) return toast("Run a scan first.", "warn");
    toast("Running 8-probe burst verify on Top 5...", "info");
    try {
      const res = await invoke("cmd_verify_top5", { rows: S.displayedRows.slice(0, 5), settings: collectSettings() });
      res.forEach(v => {
        const r = S.lastScan.rows.find(x => x.id === v.id);
        if (r) { r.loss_pct = v.loss_pct; r.p95_ms = v.p95_ms || r.p95_ms; r.burst_loss = v.burst_loss; r.tested = true; }
      });
      renderResultsTable();
      openModal(`<div class="sec-title">DEEP 8-PROBE BURST VERIFICATION</div><pre class="out-box">${escHtml(res.map(v => `[${v.status.padEnd(9)}] ${v.name.slice(0, 26).padEnd(26)} P95=${v.p95_ms}ms Loss=${v.loss_pct}% Burst=${v.burst_loss}`).join("\n"))}</pre><div class="row"><div class="spacer"></div><button class="btn primary" onclick="closeModal()">Close</button></div>`);
    } catch (e) { toast(String(e), "error"); }
  };
  $("btnPinA").onclick = () => {
    if (!S.lastScan?.rows?.length) return toast("Run a scan first.", "warn");
    S.pinnedSnapA = { isp: S.settings.isp_name, map: Object.fromEntries(S.lastScan.rows.map(r => [r.id, r])) };
    toast(`Pinned Snapshot A (${S.settings.isp_name} — ${S.lastScan.rows.length} combos)`, "accent");
  };
  $("btnDiffAB").onclick = () => {
    if (!S.pinnedSnapA || !S.lastScan?.rows) return toast("Pin Snapshot A and run Scan B first!", "warn");
    const a = S.pinnedSnapA.map, b = Object.fromEntries(S.lastScan.rows.map(r => [r.id, r]));
    const lines = [`=== DIFF: A (${S.pinnedSnapA.isp}) ↔ B (${S.settings.isp_name}) ===`];
    for (const [k, rb] of Object.entries(b).slice(0, 30)) {
      if (a[k]) { const d = rb.avg_ms - a[k].avg_ms; lines.push(`${d <= 0 ? "▼" : "▲"} ${Math.abs(d).toFixed(1).padStart(5)}ms | ${rb.avg_ms}ms | wg:${rb.port} | ${rb.name}`); }
      else lines.push(`+ NEW     | ${rb.avg_ms}ms | wg:${rb.port} | ${rb.name}`);
    }
    openModal(`<div class="sec-title">SCAN SNAPSHOT DIFF (A ↔ B)</div><pre class="out-box" style="max-height:60vh;">${escHtml(lines.join("\n"))}</pre><div class="row"><div class="spacer"></div><button class="btn primary" onclick="closeModal()">Close</button></div>`);
  };
  $("btnSniper").onclick = () => {
    S.sniperActive = !S.sniperActive;
    $("btnSniper").textContent = S.sniperActive ? "Sniper: HUNTING" : "Sniper: OFF";
    $("btnSniper").className = S.sniperActive ? "btn warn sm" : "btn sm";
    clearInterval(S.sniperTimer);
    if (S.sniperActive) {
      toast("Sniper Mode active — hunting for qualified open port...", "warn");
      S.sniperTimer = setInterval(async () => {
        if (!S.sniperActive || S.isScanning) return;
        await runScan("full");
        const qgMax = parseFloat($("set_quality_guard_max_ms").value) || 260;
        const best = (S.lastScan?.rows || []).find(r => r.ping_ms <= qgMax && r.crypto_status === "VERIFIED");
        if (best) { S.sniperActive = false; clearInterval(S.sniperTimer); $("btnSniper").textContent = "Sniper: OFF"; $("btnSniper").className = "btn sm"; connectRow(best); }
      }, 30000);
    }
  };

  // Diagnostics Tab
  $("btnRunDpi").onclick = async () => {
    $("outDpi").textContent = "Running DPI Fingerprint & Censorship Analyzer...";
    try {
      const r = await invoke("cmd_run_dpi", { settings: collectSettings() });
      S.lastDpiFix = r.auto_fix; $("btnApplyDpiFix").disabled = false;
      $("outDpi").textContent = `=== VERDICT: ${r.verdict} ===\n\n` + r.findings.map(f => `[${f.status.padEnd(4)}] ${f.name.padEnd(24)} ${f.detail}`).join("\n") + "\n\n--- Recommendations ---\n• " + r.recommendations.join("\n• ");
    } catch (e) { $("outDpi").textContent = `Error: ${e}`; toast(String(e), "error"); }
  };
  $("btnApplyDpiFix").onclick = () => {
    const fx = S.lastDpiFix || {};
    if (fx.mtu_value) $("selMtu").value = fx.mtu_value;
    if (fx.preset) $("selPreset").value = fx.preset;
    if (fx.awg_enabled) $("chkAwg").checked = true;
    if (fx.stealth_pacing) $("chkStealthPacing").checked = true;
    saveSettingsNow(); refreshAwgStealth();
  };
  let scSamples = [];
  $("btnSpeedCurve").onclick = async () => {
    scSamples = []; drawSpeedCurve([]); $("outHealth").textContent = "Running 10s Speed Curve (detecting 3s DPI throttling)...";
    const r = await invoke("cmd_run_speed_curve");
    drawSpeedCurve(r.samples, `${r.verdict} (${r.avg_mbps} Mbps)`);
    $("outHealth").textContent = `=== 10s SPEED CURVE ===\nVerdict: ${r.verdict}\n${r.details}\nSamples: [${r.samples.join(", ")}]`;
  };
  $("btnReadiness").onclick = async () => {
    $("outHealth").textContent = "Testing AI / Gaming / Social / Dev Readiness concurrently...";
    const items = await invoke("cmd_readiness_matrix");
    $("outHealth").textContent = "=== AI / GAMING / SOCIAL / DEV READINESS ===\n" + items.map(i => `[${i.category.padEnd(6)}] ${i.ok ? "✓" : "✕"} ${i.label.padEnd(22)} ${i.ms ? i.ms + "ms" : "----"} (${i.note})`).join("\n");
  };
  $("btnSnapBefore").onclick = async () => {
    $("outHealth").textContent = "Capturing Before-VPN Baseline...";
    S.beforeVpnSnap = await invoke("cmd_full_speed_probe");
    $("outHealth").textContent = `=== BEFORE-VPN BASELINE ===\nIP: ${S.beforeVpnSnap.ip} | Colo: ${S.beforeVpnSnap.colo} (${S.beforeVpnSnap.loc})\nDL: ${S.beforeVpnSnap.dl_mbps} Mbps | UL: ${S.beforeVpnSnap.ul_mbps} Mbps`;
  };
  $("btnCompareAfter").onclick = async () => {
    if (!S.beforeVpnSnap) return toast("Click Snap Before first!", "warn");
    const a = await invoke("cmd_full_speed_probe"), b = S.beforeVpnSnap;
    $("outHealth").textContent = `=== BEFORE vs AFTER VPN ===\nIP:   ${b.ip} → ${a.ip}\nColo: ${b.colo} (${b.loc}) → ${a.colo} (${a.loc})\nDL:   ${b.dl_mbps} → ${a.dl_mbps} Mbps\nUL:   ${b.ul_mbps} → ${a.ul_mbps} Mbps`;
  };
  $("btnMtu").onclick = async () => {
    $("outDoctor").textContent = "Binary-searching optimal WireGuard MTU...";
    const [mtu, msg] = await invoke("cmd_detect_mtu");
    $("selMtu").value = String(mtu); saveSettingsNow(true);
    $("outDoctor").textContent = `✓ ${msg}\n✓ Applied MTU=${mtu}!`;
  };
  $("btnPolicing").onclick = async () => {
    $("outDoctor").textContent = "Testing 64B / 512B / 1280B Packet Policing...";
    const rows = await invoke("cmd_policing_probe");
    $("outDoctor").textContent = "=== PACKET-SIZE POLICING ===\n" + rows.map(r => `${String(r.size_b).padStart(4)}B | ${r.avg_ms != null ? r.avg_ms + "ms" : "TIMEOUT"} | Loss ${r.loss_pct}% | ${r.status}`).join("\n");
  };
  $("btnTlsMtu").onclick = async () => { const [ok, m] = await invoke("cmd_tls_mtu_sanity"); $("outDoctor").textContent = `[${ok ? "OK" : "WARN"}] ${m}`; };
  $("btnColo").onclick = async () => { const c = await invoke("cmd_cf_colo"); $("outDoctor").textContent = `=== CLOUDFLARE COLO ===\nIP: ${c.ip} | Country: ${c.loc} | Colo: ${c.colo} | WARP: ${c.warp} | TLS: ${c.tls}`; };
  $("btnFlushDns").onclick = async () => { try { const m = await invoke("cmd_flush_dns"); $("outDoctor").textContent = m; toast("DNS Cache Flushed!", "accent"); } catch (e) { toast(String(e), "error"); } };
  $("btnIpv6").onclick = async () => { const [st, m] = await invoke("cmd_ipv6_leak"); $("outDoctor").textContent = `[IPv6 ${st}] ${m}`; };
  $("btnBufferbloat").onclick = async () => {
    $("outDnsBloat").textContent = "Running Bufferbloat test (Idle vs Loaded ping)...";
    const r = await invoke("cmd_bufferbloat");
    $("outDnsBloat").textContent = r.ok ? `=== BUFFERBLOAT GRADE: ${r.grade} ===\nIdle Ping:   ${r.idle_ms} ms\nLoaded Ping: ${r.loaded_ms} ms (+${r.delta_ms} ms)` : "Bufferbloat test failed.";
  };
  $("btnEncDns").onclick = async () => {
    $("outDnsBloat").textContent = "Benchmarking DoH (HTTPS) & DoT (TCP 853)...";
    const rows = await invoke("cmd_bench_encrypted_dns");
    $("outDnsBloat").textContent = "=== ENCRYPTED DNS (DoH / DoT 853) ===\n" + rows.map(r => `${r.name.padEnd(14)} | DoH: ${r.doh_ms != null ? r.doh_ms + "ms" : "BLOCKED"} | DoT(853): ${r.dot_ms != null ? r.dot_ms + "ms" : "BLOCKED"}`).join("\n");
  };

  // Gaming & Anti-Sanction DNS Tab
  $("btnRunGame").onclick = async () => {
    const tb = $("tbodyGame"); tb.innerHTML = `<tr><td colspan="10">Profiling routes...</td></tr>`;
    const rows = await invoke("cmd_game_route_profiler", { preset: $("selGamePreset").value });
    tb.innerHTML = "";
    rows.forEach(r => {
      const cls = r.grade === "S+" ? "c-acc" : r.grade === "A" ? "c-blue" : r.grade === "B" ? "c-yel" : "c-red";
      const tr = document.createElement("tr"); tr.className = cls;
      tr.innerHTML = `<td>${escHtml(r.grade)}</td><td class="left">${escHtml(r.label)}</td><td class="left">${escHtml(r.endpoint)}</td><td>${r.reachable ? r.avg_ms + "ms" : "-"}</td><td>${r.reachable ? r.p50_ms + "ms" : "-"}</td><td>${r.reachable ? r.p95_ms + "ms" : "-"}</td><td>${r.reachable ? r.p99_ms + "ms" : "-"}</td><td>${r.reachable ? r.jitter_ms + "ms" : "-"}</td><td>${r.loss_pct}%</td><td>${r.burst_loss}</td>`;
      tb.appendChild(tr);
    });
  };
  $("btnBenchSanction").onclick = async () => {
    const rows = await invoke("cmd_bench_anti_sanction_dns");
    S.sanctionRows = rows; S.selectedSanctionIdx = 0;
    const tb = $("tbodySanction"); tb.innerHTML = "";
    rows.forEach((r, idx) => {
      const tr = document.createElement("tr");
      tr.className = (r.ok ? (r.avg_ms < 60 ? "c-acc" : "c-yel") : "c-red") + (idx === 0 ? " selected" : "");
      tr.innerHTML = `<td class="left">${escHtml(r.name)}</td><td>${escHtml(r.primary)}</td><td>${escHtml(r.secondary)}</td><td>${r.ok ? r.avg_ms + " ms" : "TIMEOUT"}</td>`;
      tr.onclick = () => { S.selectedSanctionIdx = idx; tb.querySelectorAll("tr").forEach((x, i) => x.classList.toggle("selected", i === idx)); };
      tb.appendChild(tr);
    });
  };
  $("btnApplyWinDns").onclick = async () => {
    const r = S.sanctionRows[S.selectedSanctionIdx]; if (!r) return toast("Benchmark DNS first.", "warn");
    try { toast(await invoke("cmd_apply_windows_dns", { primary: r.primary, secondary: r.secondary }), "accent"); } catch (e) { toast(String(e), "error"); }
  };
  $("btnRestoreDhcp").onclick = async () => { try { toast(await invoke("cmd_restore_windows_dhcp"), "info"); } catch (e) { toast(String(e), "error"); } };

  // CIDR, WARP & Tools Tab
  $("btnLoadWarpPreset").onclick = () => { $("txtCidr").value = WARP_PRESETS[$("selWarpPreset").value]; toast("Loaded WARP CIDR preset!", "accent"); };
  $("btnRegWarp").onclick = async () => {
    toast("Registering free Cloudflare WARP credentials...", "info");
    try {
      const w = await invoke("cmd_register_warp");
      $("edCidrPub").value = w.peer_pubkey; $("edWarpPriv").value = w.privkey;
      $("edWarpAddr").value = w.address_v4; $("edWarpRes").value = w.reserved;
      await saveSettingsNow(true);
      toast(`WARP Registered! Address: ${w.address_v4} | Reserved: ${w.reserved}`, "accent");
    } catch (e) { toast(String(e), "error"); }
  };
  $("btnScanCidr").onclick = () => { switchPage(0); runScan("cidr", { cidr_text: $("txtCidr").value, cidr_pubkey: $("edCidrPub").value, cidr_ports: $("edCidrPorts").value }); };
  $("btnRunTuner").onclick = async () => {
    $("outTuner").textContent = "Benchmarking 6 WireGuard / AmneziaWG 1.5 CPS profiles...";
    try {
      const res = await invoke("cmd_run_awg_tuner", { settings: collectSettings() });
      S.lastTunerWinner = res[0]?.replied > 0 ? res[0] : null;
      $("btnApplyTuner").disabled = !S.lastTunerWinner;
      $("outTuner").textContent = "=== AWG AUTO-TUNER RESULTS ===\n" + res.map((r, i) => `#${i + 1} [${String(r.rate_pct).padStart(5)}%] (${r.replied}/${r.total}) best ${r.best_ms != null ? Math.round(r.best_ms) + "ms" : "DEAD"} | ${r.name}`).join("\n");
    } catch (e) { $("outTuner").textContent = String(e); }
  };
  $("btnApplyTuner").onclick = () => {
    if (!S.lastTunerWinner) return;
    $("chkAwg").checked = S.lastTunerWinner.awg_enabled;
    for (const [k, v] of Object.entries(S.lastTunerWinner.awg_params || {})) { if ($(`awg_${k}`)) $(`awg_${k}`).value = v; }
    refreshAwgStealth(); saveSettingsNow();
  };
  $("btnAuditKeys").onclick = async () => {
    $("outTuner").textContent = "Auditing unique PrivateKeys via Noise_IKpsk2...";
    try {
      const res = await invoke("cmd_audit_account_keys", { settings: collectSettings() });
      $("outTuner").textContent = "=== ACCOUNT KEY AUDITOR ===\n" + res.map(r => `Key #${r.index} (${r.key_preview}) | ${r.server_count} srvs | ${r.status} (ver=${r.verified}, cok=${r.cookie}, fake=${r.spoofed})`).join("\n");
    } catch (e) { $("outTuner").textContent = String(e); }
  };
  const doKeygen = async () => { const k = await invoke("cmd_keygen"); $("edKgPriv").value = k.privkey; $("edKgPub").value = k.pubkey; $("edKgPsk").value = k.psk; };
  $("btnKeygen").onclick = doKeygen; doKeygen();
  $("btnDerivePub").onclick = async () => { try { $("edKgPub").value = await invoke("cmd_derive_pubkey", { privkey: $("edKgPriv").value }); toast("Derived X25519 PublicKey!", "accent"); } catch (e) { toast(String(e), "error"); } };
  $("btnValidateCfgs").onclick = async () => {
    const r = await invoke("cmd_validate_configs");
    openModal(`<div class="sec-title">CONFIG HEALTH VALIDATOR</div><pre class="out-box">Loaded Servers: ${r.total}\nUnique PrivateKeys: ${r.unique_privkeys}\nWith PresharedKey: ${r.with_psk}\nWith AWG Params: ${r.with_awg}\nIPv6 Endpoints: ${r.ipv6_count}\nNative Ports: [${r.native_ports.join(", ")}]\nStatus: ${r.healthy ? "HEALTHY ✓" : "ISSUES FOUND ⚠"}</pre><div class="row"><div class="spacer"></div><button class="btn primary" onclick="closeModal()">Close</button></div>`);
  };
  $("btnOpenConverter").onclick = () => openUniversalConverterModal("");
  $("btnAddSub").onclick = () => {
    const url = $("edSubUrl").value.trim();
    if (!url.startsWith("http://") && !url.startsWith("https://")) return toast("Enter a valid http(s):// subscription URL.", "warn");
    const name = $("edSubName").value.trim() || `Sub #${(S.settings.subscriptions || []).length + 1}`;
    S.settings.subscriptions = S.settings.subscriptions || [];
    S.settings.subscriptions.push({ name, url, enabled: true });
    $("edSubName").value = ""; $("edSubUrl").value = "";
    renderSubscriptionsList(); saveSettingsNow(true);
    toast(`Added subscription '${name}'!`, "accent");
  };
  $("btnRefreshSubs").onclick = async () => {
    const subs = S.settings.subscriptions || [];
    if (!subs.length) return toast("Add at least one subscription URL first.", "warn");
    toast("Syncing all enabled subscriptions...", "info");
    try {
      const res = await invoke("cmd_refresh_subscriptions", { subs });
      $("lblSource").textContent = `| ${res.description}`;
      $("lblSource").style.color = "var(--accent)";
      switchPage(0);
      toast(`Synced ${res.servers.length} servers — starting scan!`, "accent");
      runScan("full");
    } catch (e) { toast(String(e), "error"); }
  };

  // Router & Multi-Hop Tab
  $("btnResolveDom").onclick = async () => {
    const [cidrs, failed] = await invoke("cmd_resolve_domains", { domains: $("edDomResolve").value });
    if (cidrs.length) {
      const cur = $("edSplitEx").value.split(",").map(s => s.trim()).filter(Boolean);
      $("edSplitEx").value = [...new Set([...cur, ...cidrs])].join(", ");
      toast(`Resolved +${cidrs.length} CIDR(s) into Split-Tunnel Excludes!`, "accent");
    } else toast(`Failed: ${failed.join(", ")}`, "warn");
  };
  $("chkAwg").onchange = refreshAwgStealth;
  for (const k of ["Jc", "Jmin", "Jmax", "S1", "S2", "H1", "H2", "H3", "H4", "I1"]) $(`awg_${k}`).oninput = refreshAwgStealth;
  $("selCpsPreset").onchange = () => { $("awg_I1").value = $("selCpsPreset").value; if ($("selCpsPreset").value) $("chkAwg").checked = true; refreshAwgStealth(); };
  $("btnRandAwg").onclick = async () => {
    const p = await invoke("cmd_randomize_awg");
    $("chkAwg").checked = true;
    for (const [k, v] of Object.entries(p)) if ($(`awg_${k}`)) $(`awg_${k}`).value = v;
    refreshAwgStealth(); toast("Generated valid randomized AmneziaWG params!", "accent");
  };
  $("btnSaveCfg").onclick = () => saveSettingsNow();
  $("btnPushRtr").onclick = () => pushMikrotik(getSelectedRow());
  $("btnRollbackRtr").onclick = async () => { try { toast(await invoke("cmd_rollback_mikrotik"), "accent"); } catch (e) { toast(String(e), "warn"); } };
  $("btnRefreshExp").onclick = refreshExports;
  $("chkDiverse").onchange = refreshExports;
  $("chkMultiHop").onchange = refreshExports;
  document.querySelectorAll("#expSubtabs .subtab").forEach(b => b.onclick = () => {
    S.activeExpTab = b.dataset.exp;
    document.querySelectorAll("#expSubtabs .subtab").forEach(x => x.classList.toggle("active", x === b));
    $("outExport").textContent = S.exportMap[S.activeExpTab] || "";
  });
  $("btnCopyExp").onclick = () => copyText($("outExport").textContent, true);
  $("btnQrExp").onclick = async () => {
    let payload = ($("outExport").textContent || "").trim();
    if (!payload) return toast("Run a scan first.", "warn");
    if (S.activeExpTab === "nekobox") payload = payload.split("\n")[0].trim();
    if (payload.length > 2600) return toast("Active tab payload is too large for a single QR code — copy or save to file instead.", "warn");
    try {
      const mat = await invoke("cmd_make_qr_matrix", { payload });
      const c = document.createElement("canvas"); c.width = 360; c.height = 360;
      paintQrOnCanvas(c.getContext("2d"), mat, 0, 0, 360);
      showCanvasPngModal(`Client QR — ${S.activeExpTab.toUpperCase()}`, c, `wg_${S.activeExpTab}_qr.png`);
    } catch (e) { toast(String(e), "error"); }
  };
  $("btnSaveExp").onclick = async () => {
    const names = {
      router: "mikrotik_openwrt.rsc", failover: "mikrotik_failover.rsc", singbox: "singbox_failover.json",
      amnezia: "amnezia_vpn_uri.txt", hiddify: "hiddify_profile.json", nekobox: "nekobox_links.txt",
      mihomo: "clash_mihomo.yaml", xray: "xray_wg.json", wow: "warp_in_warp.json"
    };
    try { toast(await invoke("cmd_save_text_dialog", { defaultName: names[S.activeExpTab] || "export.txt", content: $("outExport").textContent }), "accent"); } catch {}
  };

  // World Map click to filter + History Tab
  $("worldCanvas").onclick = ev => {
    const rect = $("worldCanvas").getBoundingClientRect();
    const x = (ev.clientX - rect.left) * ($("worldCanvas").width / rect.width);
    const y = (ev.clientY - rect.top) * ($("worldCanvas").height / rect.height);
    for (const hb of WORLD_HITBOXES) {
      if (Math.hypot(x - hb.x, y - hb.y) <= hb.r) { $("edSearch").value = hb.country; renderResultsTable(); switchPage(0); toast(`Filtered -> ${hb.country}`, "info"); break; }
    }
  };
  $("btnRefreshHist").onclick = refreshHistoryUI;
  $("btnClearHist").onclick = async () => { if (confirm("Delete all scan history?")) { await invoke("cmd_clear_history"); refreshHistoryUI(); } };

  // Settings & Vault Tab
  $("selTheme").onchange = () => { applyTheme($("selTheme").value); saveSettingsNow(true); };
  $("chkLiteMode").onchange = () => { applyLiteMode(); saveSettingsNow(true); };
  $("chkCompactRows").onchange = applyCompactRows;
  $("btnCheckUpdate").onclick = () => checkUpdates(false);
  invoke("cmd_get_windows_integration").then(st => {
    $("chkWinSendTo").checked = !!st.sendto;
    $("chkWinConfAssoc").checked = !!st.conf_assoc;
  }).catch(() => {});
  $("chkWinSendTo").onchange = async () => {
    try { toast(await invoke("cmd_toggle_sendto", { enable: $("chkWinSendTo").checked }), "accent"); }
    catch (e) { toast(String(e), "error"); }
  };
  $("chkWinConfAssoc").onchange = async () => {
    try { toast(await invoke("cmd_toggle_conf_assoc", { enable: $("chkWinConfAssoc").checked }), "accent"); }
    catch (e) { toast(String(e), "error"); }
  };
  $("btnSaveAll").onclick = () => saveSettingsNow();
  $("btnClearBl").onclick = () => { S.settings.blacklist = {}; saveSettingsNow(true); renderResultsTable(); toast("Blacklist cleared.", "accent"); };
  $("btnExportVault").onclick = async () => {
    await saveSettingsNow(true);
    const pwd = prompt("Enter a strong password to encrypt your .wgvault backup:");
    if (!pwd) return;
    try { toast(await invoke("cmd_export_vault", { password: pwd }), "accent"); } catch (e) { toast(String(e), "error"); }
  };
  $("btnImportVault").onclick = async () => {
    const pwd = prompt("Enter your .wgvault password:");
    if (!pwd) return;
    try { const cfg = await invoke("cmd_import_vault", { password: pwd }); populateSettingsUI(cfg); await refreshHistoryUI(); toast("Encrypted vault restored!", "accent"); } catch (e) { toast(String(e), "error"); }
  };

  // Tauri Real-Time Event Listeners (streamed directly from Rust tokio engine!)
  await listen("scan-hit", ev => CyberRadar.addHit(ev.payload.ping_ms));
  await listen("scan-stats", ev => {
    const d = ev.payload;
    $("progFill").style.width = `${Math.min(100, d.pct)}%`;
    setStatus(d.msg);
    const eta = Math.round(d.eta_s || 0);
    const etaS = `${String(Math.floor(eta / 60)).padStart(2, "0")}:${String(eta % 60).padStart(2, "0")}`;
    $("lblForensics").textContent = `${Math.round(d.pps)} pps | ETA ${etaS} | ✓ Verified: ${d.verified} • ⚠ Cookie: ${d.cookie} • ✕ Spoofed: ${d.spoofed}`;
  });
  await listen("speed-tick", ev => {
    scSamples.push(ev.payload.mbps);
    drawSpeedCurve(scSamples, `t=${ev.payload.sec}s • ${ev.payload.mbps} Mbps`);
  });
  await listen("tunnel-bench-progress", ev => {
    const p = ev.payload || {};
    if ($("bench3Status") && p.msg) $("bench3Status").textContent = p.msg;
    if ($("bench3Out") && p.msg) $("bench3Out").textContent += `\n${p.msg}`;
  });
  await listen("global-hotkey-toggle", async () => {
    if (S.settings?.global_hotkey_enabled === false) return;
    logConsole("HOTKEY", "Ctrl+Alt+W triggered!");
    if (S.connectedRow) {
      await disconnectTunnel();
      invoke("cmd_send_notification", { title: "WG Scanner Ultimate", body: "Disconnected via Global Hotkey (Ctrl+Alt+W)." }).catch(() => {});
    } else if (!S.isScanning) {
      invoke("cmd_send_notification", { title: "WG Scanner Ultimate", body: "Smart Connect started via Ctrl+Alt+W..." }).catch(() => {});
      await runSmartConnect();
      if (S.connectedRow) {
        invoke("cmd_send_notification", { title: "WG Scanner Connected", body: `${S.connectedRow.name} (${Math.round(S.connectedRow.ping_ms)}ms • wg:${S.connectedRow.port})` }).catch(() => {});
      }
    }
  });

  // Native Tauri v2 Multi-File Drag & Drop + Single-Instance External File Open (Send To / Double-Click)
  await listen("external-open-files", ev => handleIncomingPaths(ev.payload));
  try {
    if (typeof appWin.onDragDropEvent === "function") {
      await appWin.onDragDropEvent(async ev => {
        const p = ev?.payload;
        if (!p) return;
        const overlay = $("dropOverlay");
        if (p.type === "over" || p.type === "enter") {
          overlay?.classList.add("open");
        } else if (p.type === "leave") {
          overlay?.classList.remove("open");
        } else if (p.type === "drop") {
          overlay?.classList.remove("open");
          await handleIncomingPaths(p.paths || []);
        }
      });
    }
  } catch {}

  // Keyboard Shortcuts
  document.addEventListener("keydown", ev => {
    const inField = ["INPUT", "TEXTAREA", "SELECT"].includes(document.activeElement?.tagName);
    if (ev.ctrlKey && ev.key.toLowerCase() === "k") { ev.preventDefault(); openCommandPalette(); }
    else if (ev.ctrlKey && ev.key.toLowerCase() === "p") { ev.preventDefault(); togglePrivacyMode(); }
    else if (ev.shiftKey && ev.key === "Escape") { ev.preventDefault(); panicDisconnect(); }
    else if (ev.key === "Escape") closeModal();
    else if (!inField && ev.ctrlKey && ev.key === "Enter") { ev.preventDefault(); connectRow(getSelectedRow()); }
    else if (!inField && ev.ctrlKey && ev.key.toLowerCase() === "q") { ev.preventDefault(); showQrModal(getSelectedRow()); }
    else if (ev.ctrlKey && (ev.key === "=" || ev.key === "+")) { ev.preventDefault(); S.tableFontPx = Math.min(16, S.tableFontPx + 1); document.documentElement.style.setProperty("--tbl-size", `${S.tableFontPx}px`); }
    else if (ev.ctrlKey && ev.key === "-") { ev.preventDefault(); S.tableFontPx = Math.max(9, S.tableFontPx - 1); document.documentElement.style.setProperty("--tbl-size", `${S.tableFontPx}px`); }
    else if (ev.code === "Space" && S.isScanning && !inField) { ev.preventDefault(); $("btnPause").click(); }
  });

  CyberRadar.init();
  drawSpeedCurve([]);
  drawHistogram([]);
  loadActiveProfileSource();
  refreshHistoryUI();
  invoke("cmd_take_pending_open_paths").then(paths => {
    if (paths && paths.length) handleIncomingPaths(paths);
  }).catch(() => {});
  if (S.settings.auto_refresh_subs && (S.settings.subscriptions || []).some(s => s.enabled)) {
    invoke("cmd_refresh_subscriptions", { subs: S.settings.subscriptions }).then(res => {
      if (res.servers?.length) {
        $("lblSource").textContent = `| ${res.description}`;
        $("lblSource").style.color = "var(--accent)";
        logConsole("SUBS", `Auto-synced ${res.description}`);
      }
    }).catch(() => {});
  }
  if (S.settings.check_updates_on_start !== false) {
    setTimeout(() => checkUpdates(true), 2800);
  }
  if (!S.settings.onboarding_done) {
    setTimeout(() => openOnboardingModal(), 600);
  }
  invoke("cmd_check_dual_stack").then(([ok, desc]) => {
    $("lblDualStack").textContent = `🌐 ${desc}`;
    $("lblDualStack").style.color = ok ? "var(--accent)" : "var(--muted)";
  });
  setInterval(pollTelemetry, 2000);
  // Background Scheduled Auto-Scan + Tray Monitor Health Alerts (every 30s tick)
  setInterval(async () => {
    if (S.isScanning) return;
    const now = new Date();
    const nowMs = now.getTime();
    // #18 Scheduled Auto-Scan (interval or daily HH:MM)
    if (S.settings?.scheduler_enabled) {
      const hhmm = (S.settings.scheduler_time_hhmm || "").trim();
      const curHHMM = `${String(now.getHours()).padStart(2, "0")}:${String(now.getMinutes()).padStart(2, "0")}`;
      const dayKey = `${now.getFullYear()}-${now.getMonth()}-${now.getDate()}-${curHHMM}`;
      const dueTime = hhmm.length === 5 && curHHMM === hhmm && S.lastSchedDayKey !== dayKey;
      const intervalMs = Math.max(10, S.settings.scheduler_interval_min || 120) * 60000;
      const dueInterval = !hhmm && (nowMs - S.lastSchedRunMs >= intervalMs);
      if (dueTime || dueInterval) {
        S.lastSchedRunMs = nowMs;
        S.lastSchedDayKey = dayKey;
        logConsole("SCHED", "Running Scheduled Auto-Scan...");
        await runScan("full");
        const top = S.lastScan?.rows?.[0];
        if (top) {
          invoke("cmd_send_notification", {
            title: "Scheduled Scan Complete",
            body: `Best: ${top.name} (${Math.round(top.ping_ms)}ms • ${top.rank_grade} • wg:${top.port})`
          }).catch(() => {});
        }
        return;
      }
    }
    // #6 Background Tray Monitor + Windows Toast Alert
    if (S.settings?.tray_monitor_enabled) {
      const monMs = Math.max(2, S.settings.tray_monitor_interval_min || 10) * 60000;
      if (nowMs - S.lastTrayCheckMs >= monMs) {
        S.lastTrayCheckMs = nowMs;
        const target = S.connectedRow || (S.displayedRows || []).find(r => r.favorite) || S.displayedRows?.[0];
        if (target) {
          try {
            const [[ms, st]] = await invoke("cmd_probe_duel_round", { rows: [target], settings: collectSettings() });
            if (ms == null || st === "SPOOFED") {
              invoke("cmd_send_notification", {
                title: "⚠ WG Server Alert",
                body: `${target.name} (wg:${target.port}) did not respond (${st}). Open WG Scanner to switch!`
              }).catch(() => {});
            }
          } catch {}
        }
      }
    }
  }, 30000);
  logConsole("SYSTEM", `WG Scanner Ultimate v1.3 (Rust Quantum Apex) ready — made with ❤️ by @airezvm`);
}

boot();
