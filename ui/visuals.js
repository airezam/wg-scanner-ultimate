/* WG Scanner Ultimate v1.0 — 60fps Canvas Visuals, Crisp SVG Brand Icons & PNG Card Studio */

const SVG_ICONS = {
  telegram: `<svg viewBox="0 0 64 64" fill="none"><defs><linearGradient id="tgG" x1="0" y1="0" x2="64" y2="64"><stop stop-color="#37aee2"/><stop offset="1" stop-color="#1e96c8"/></linearGradient></defs><circle cx="32" cy="32" r="30" fill="url(#tgG)"/><path d="M14.5 32.2 48 18.8 42.2 46.8 31.8 39.2 26.5 44 27.2 35.8 42.5 23.2 23.5 34z" fill="#fff"/></svg>`,
  instagram: `<svg viewBox="0 0 64 64" fill="none"><defs><linearGradient id="igG" x1="8" y1="56" x2="56" y2="8"><stop stop-color="#feda75"/><stop offset=".28" stop-color="#fa7e1e"/><stop offset=".58" stop-color="#d62976"/><stop offset=".82" stop-color="#962fbf"/><stop offset="1" stop-color="#4f5bd5"/></linearGradient></defs><rect x="3" y="3" width="58" height="58" rx="15" fill="url(#igG)"/><rect x="15" y="15" width="34" height="34" rx="9.5" stroke="#fff" stroke-width="4.2"/><circle cx="32" cy="32" r="8.2" stroke="#fff" stroke-width="4.2"/><circle cx="42.4" cy="21.6" r="2.6" fill="#fff"/></svg>`,
  github: `<svg viewBox="0 0 64 64" fill="none"><circle cx="32" cy="32" r="30" fill="#161b22" stroke="#94a3b8" stroke-width="2"/><path fill="#f8fafc" fill-rule="evenodd" clip-rule="evenodd" d="M32 13c-10.5 0-19 8.5-19 19 0 8.4 5.4 15.5 13 18 1 .2 1.3-.4 1.3-.9v-3.3c-5.3 1.1-6.4-2.5-6.4-2.5-.9-2.2-2.1-2.8-2.1-2.8-1.7-1.2.1-1.2.1-1.2 1.9.1 2.9 2 2.9 2 1.7 2.9 4.4 2.1 5.5 1.6.2-1.2.7-2.1 1.2-2.6-4.2-.5-8.7-2.1-8.7-9.4 0-2.1.7-3.8 2-5.1-.2-.5-.9-2.4.2-5 0 0 1.6-.5 5.2 2 1.5-.4 3.1-.6 4.7-.6s3.2.2 4.7.6c3.6-2.5 5.2-2 5.2-2 1 2.6.4 4.5.2 5 1.2 1.3 2 3 2 5.1 0 7.3-4.5 8.9-8.7 9.4.7.6 1.3 1.7 1.3 3.5v5.2c0 .5.4 1.1 1.3.9 7.6-2.5 13-9.6 13-18 0-10.5-8.5-19-19-19z"/></svg>`,
};

const THEME_CACHE = Object.create(null);
function invalidateThemeCache() {
  for (const k of Object.keys(THEME_CACHE)) delete THEME_CACHE[k];
}
function cssVar(name) {
  if (THEME_CACHE[name]) return THEME_CACHE[name];
  const v = getComputedStyle(document.documentElement).getPropertyValue(name).trim() || "#00e676";
  THEME_CACHE[name] = v;
  return v;
}

// 1. Live Cyber Radar (Adaptive 60fps when scanning / 20fps idle / 0fps hidden or off-tab)
const CyberRadar = {
  angle: 0,
  scanning: false,
  blips: [],
  lastFrame: 0,
  init() {
    const loop = ts => {
      const lite = document.body.classList.contains("lite-mode");
      const rc = document.getElementById("radarCanvas");
      const page = rc ? rc.closest(".page") : null;
      const visible = !lite && !document.hidden && (!page || page.classList.contains("active"));
      if (visible) {
        const minDelta = this.scanning ? 16 : 48;
        if (ts - this.lastFrame >= minDelta) {
          this.lastFrame = ts;
          this.angle = (this.angle + (this.scanning ? 0.085 : 0.036)) % (Math.PI * 2);
          this.draw();
        }
      }
      requestAnimationFrame(loop);
    };
    requestAnimationFrame(loop);
  },
  addHit(pingMs) {
    const rad = Math.min(0.92, Math.max(0.15, pingMs / 250));
    const col = pingMs < 85 ? cssVar("--accent") : pingMs < 150 ? cssVar("--yellow") : cssVar("--orange");
    this.blips.push({ ang: this.angle, r: rad, col, born: performance.now() });
    if (this.blips.length > 40) this.blips.shift();
  },
  draw() {
    const c = document.getElementById("radarCanvas");
    if (!c) return;
    const ctx = c.getContext("2d");
    const w = c.width, h = c.height, cx = w / 2, cy = h / 2, R = Math.min(w, h) * 0.44;
    const acc = cssVar("--accent"), border = cssVar("--border"), mut = cssVar("--muted");

    ctx.clearRect(0, 0, w, h);
    ctx.strokeStyle = border;
    ctx.lineWidth = 1.5;
    for (const f of [0.33, 0.66, 1.0]) {
      ctx.beginPath(); ctx.arc(cx, cy, R * f, 0, Math.PI * 2); ctx.stroke();
    }
    ctx.beginPath();
    ctx.moveTo(cx - R, cy); ctx.lineTo(cx + R, cy);
    ctx.moveTo(cx, cy - R); ctx.lineTo(cx, cy + R);
    ctx.stroke();

    // Glowing sweep cone
    const sweepSpan = this.scanning ? 0.85 : 0.45;
    for (let i = 0; i < 16; i++) {
      const a0 = this.angle - (i / 16) * sweepSpan;
      const a1 = this.angle - ((i + 1) / 16) * sweepSpan;
      ctx.beginPath();
      ctx.moveTo(cx, cy);
      ctx.arc(cx, cy, R, a1, a0);
      ctx.closePath();
      ctx.fillStyle = acc;
      ctx.globalAlpha = (1 - i / 16) * (this.scanning ? 0.24 : 0.1);
      ctx.fill();
    }
    ctx.globalAlpha = 1;

    // Leading beam
    ctx.strokeStyle = acc; ctx.lineWidth = 2.4;
    ctx.beginPath(); ctx.moveTo(cx, cy);
    ctx.lineTo(cx + Math.cos(this.angle) * R, cy + Math.sin(this.angle) * R);
    ctx.stroke();

    // Live hit blips
    const now = performance.now();
    this.blips = this.blips.filter(b => now - b.born < 4500);
    for (const b of this.blips) {
      const alpha = Math.max(0, 1 - (now - b.born) / 4500);
      const bx = cx + Math.cos(b.ang) * (b.r * R);
      const by = cy + Math.sin(b.ang) * (b.r * R);
      ctx.globalAlpha = alpha;
      ctx.fillStyle = b.col;
      ctx.beginPath(); ctx.arc(bx, by, 4.5, 0, Math.PI * 2); ctx.fill();
    }
    ctx.globalAlpha = 1;

    ctx.fillStyle = this.scanning ? acc : mut;
    ctx.font = "bold 17px Consolas, monospace";
    ctx.textAlign = "center";
    ctx.fillText(this.scanning ? "● SCANNING" : "RADAR IDLE", cx, h - 8);
  }
};

// 2. Live RX/TX Traffic Sparkline
const Sparkline = {
  rx: new Array(36).fill(0),
  tx: new Array(36).fill(0),
  push(r, t) {
    this.rx.push(r); this.rx.shift();
    this.tx.push(t); this.tx.shift();
    this.draw();
  },
  draw() {
    const c = document.getElementById("sparkCanvas");
    if (!c) return;
    const ctx = c.getContext("2d");
    const w = c.width, h = c.height;
    ctx.clearRect(0, 0, w, h);
    const maxV = Math.max(1024, ...this.rx, ...this.tx);
    const plot = (arr, col, fillAlpha) => {
      ctx.beginPath();
      arr.forEach((v, i) => {
        const x = (i / (arr.length - 1)) * w;
        const y = h - 4 - (v / maxV) * (h - 8);
        i === 0 ? ctx.moveTo(x, y) : ctx.lineTo(x, y);
      });
      ctx.strokeStyle = col; ctx.lineWidth = 2.2; ctx.stroke();
      ctx.lineTo(w, h); ctx.lineTo(0, h); ctx.closePath();
      ctx.fillStyle = col; ctx.globalAlpha = fillAlpha; ctx.fill(); ctx.globalAlpha = 1;
    };
    plot(this.rx, cssVar("--accent"), 0.18);
    plot(this.tx, cssVar("--blue"), 0.12);
  }
};

// 3. Latency Distribution Histogram
function drawHistogram(rows) {
  const c = document.getElementById("histCanvas");
  if (!c) return;
  const ctx = c.getContext("2d");
  const w = c.width, h = c.height;
  ctx.clearRect(0, 0, w, h);
  const bins = [
    { lbl: "<60", lo: 0, hi: 60, col: cssVar("--accent"), n: 0 },
    { lbl: "60-110", lo: 60, hi: 110, col: cssVar("--blue"), n: 0 },
    { lbl: "110-170", lo: 110, hi: 170, col: cssVar("--yellow"), n: 0 },
    { lbl: "170-250", lo: 170, hi: 250, col: cssVar("--orange"), n: 0 },
    { lbl: "250+", lo: 250, hi: 99999, col: cssVar("--red"), n: 0 },
  ];
  for (const r of rows || []) {
    const b = bins.find(x => r.ping_ms >= x.lo && r.ping_ms < x.hi);
    if (b) b.n++;
  }
  const maxN = Math.max(1, ...bins.map(b => b.n));
  const bw = (w - 40) / bins.length;
  bins.forEach((b, i) => {
    const x = 20 + i * bw + 8;
    const bh = Math.max(4, (b.n / maxN) * (h - 46));
    const y = h - 26 - bh;
    ctx.fillStyle = b.col;
    ctx.beginPath(); ctx.roundRect(x, y, bw - 16, bh, 5); ctx.fill();
    ctx.fillStyle = cssVar("--text");
    ctx.font = "bold 16px Consolas, monospace";
    ctx.textAlign = "center";
    if (b.n > 0) ctx.fillText(String(b.n), x + (bw - 16) / 2, y - 5);
    ctx.fillStyle = cssVar("--muted");
    ctx.font = "15px Consolas, monospace";
    ctx.fillText(b.lbl, x + (bw - 16) / 2, h - 7);
  });
}

// 4. 10s Speed Curve Canvas
function drawSpeedCurve(samples, verdict = "") {
  const c = document.getElementById("speedCanvas");
  if (!c) return;
  const ctx = c.getContext("2d");
  const w = c.width, h = c.height;
  ctx.clearRect(0, 0, w, h);
  if (!samples || !samples.length) {
    ctx.fillStyle = cssVar("--muted");
    ctx.font = "18px Consolas, monospace";
    ctx.textAlign = "center";
    ctx.fillText("10s Speed Curve — Detects 3-second DPI Throttling & 10KB-Drop Traps", w / 2, h / 2 + 6);
    return;
  }
  const maxV = Math.max(5, ...samples) * 1.15;
  const acc = cssVar("--accent");
  ctx.beginPath();
  samples.forEach((v, i) => {
    const x = 28 + (i / Math.max(1, samples.length - 1)) * (w - 56);
    const y = h - 20 - (v / maxV) * (h - 40);
    i === 0 ? ctx.moveTo(x, y) : ctx.lineTo(x, y);
  });
  ctx.strokeStyle = acc; ctx.lineWidth = 3; ctx.stroke();
  samples.forEach((v, i) => {
    const x = 28 + (i / Math.max(1, samples.length - 1)) * (w - 56);
    const y = h - 20 - (v / maxV) * (h - 40);
    ctx.fillStyle = acc; ctx.beginPath(); ctx.arc(x, y, 4.5, 0, Math.PI * 2); ctx.fill();
  });
  if (verdict) {
    ctx.fillStyle = verdict.includes("STABLE") ? acc : cssVar("--orange");
    ctx.font = "bold 18px Consolas, monospace"; ctx.textAlign = "right";
    ctx.fillText(verdict, w - 14, 24);
  }
}

// 5. Interactive World Latency Map
const COUNTRY_XY = {
  "united states":[0.21,0.36],"usa":[0.21,0.36],"us":[0.21,0.36],"canada":[0.22,0.25],"brazil":[0.35,0.68],
  "united kingdom":[0.48,0.28],"uk":[0.48,0.28],"gb":[0.48,0.28],"france":[0.49,0.32],"fr":[0.49,0.32],
  "spain":[0.47,0.36],"netherlands":[0.50,0.28],"nl":[0.50,0.28],"germany":[0.52,0.29],"de":[0.52,0.29],
  "switzerland":[0.51,0.32],"austria":[0.53,0.32],"italy":[0.52,0.35],"sweden":[0.53,0.21],"finland":[0.56,0.19],
  "poland":[0.54,0.28],"romania":[0.56,0.33],"turkey":[0.58,0.37],"tr":[0.58,0.37],"russia":[0.65,0.22],
  "uae":[0.64,0.45],"dubai":[0.64,0.45],"bahrain":[0.63,0.44],"india":[0.71,0.48],"singapore":[0.78,0.59],
  "hong kong":[0.81,0.47],"japan":[0.87,0.38],"jp":[0.87,0.38],"australia":[0.87,0.75],"warp":[0.50,0.42]
};
let WORLD_HITBOXES = [];

function drawWorldMap(rows) {
  const c = document.getElementById("worldCanvas");
  if (!c) return;
  const ctx = c.getContext("2d");
  const w = c.width, h = c.height;
  ctx.clearRect(0, 0, w, h);
  ctx.fillStyle = cssVar("--surface");
  ctx.fillRect(0, 0, w, h);

  // Subtle tactical grid
  ctx.strokeStyle = cssVar("--border"); ctx.lineWidth = 1; ctx.setLineDash([3, 5]);
  for (const f of [0.2, 0.4, 0.6, 0.8]) {
    ctx.beginPath(); ctx.moveTo(w * f, 0); ctx.lineTo(w * f, h); ctx.stroke();
    ctx.beginPath(); ctx.moveTo(0, h * f); ctx.lineTo(w, h * f); ctx.stroke();
  }
  ctx.setLineDash([]);

  // Stylized dark continent silhouettes
  const polys = [
    [[0.08,0.16],[0.27,0.15],[0.31,0.34],[0.24,0.50],[0.15,0.44],[0.09,0.28]],
    [[0.26,0.52],[0.37,0.56],[0.39,0.72],[0.31,0.88],[0.27,0.70]],
    [[0.45,0.18],[0.61,0.17],[0.60,0.38],[0.46,0.38]],
    [[0.46,0.41],[0.60,0.42],[0.62,0.62],[0.55,0.82],[0.48,0.68],[0.44,0.52]],
    [[0.61,0.16],[0.91,0.20],[0.88,0.49],[0.76,0.60],[0.63,0.48],[0.60,0.32]],
    [[0.79,0.66],[0.92,0.67],[0.91,0.83],[0.80,0.81]]
  ];
  ctx.fillStyle = cssVar("--card-alt"); ctx.strokeStyle = cssVar("--border"); ctx.lineWidth = 1.4;
  for (const poly of polys) {
    ctx.beginPath();
    poly.forEach(([x, y], i) => i === 0 ? ctx.moveTo(x * w, y * h) : ctx.lineTo(x * w, y * h));
    ctx.closePath(); ctx.fill(); ctx.stroke();
  }

  const byCountry = new Map();
  for (const r of rows || []) {
    const key = (r.country || "").toLowerCase();
    let coord = null;
    for (const [k, xy] of Object.entries(COUNTRY_XY)) {
      if (key.includes(k)) { coord = xy; break; }
    }
    if (!coord) continue;
    const prev = byCountry.get(r.country);
    if (!prev || r.ping_ms < prev.best) {
      byCountry.set(r.country, { country: r.country, xy: coord, best: r.ping_ms, cnt: (prev ? prev.cnt : 0) + 1 });
    } else {
      prev.cnt++;
    }
  }

  const ox = 0.63 * w, oy = 0.40 * h;
  WORLD_HITBOXES = [];
  for (const n of byCountry.values()) {
    const px = n.xy[0] * w, py = n.xy[1] * h;
    const col = n.best < 85 ? cssVar("--accent") : n.best < 140 ? cssVar("--blue") : n.best < 200 ? cssVar("--yellow") : cssVar("--orange");
    ctx.strokeStyle = col; ctx.globalAlpha = 0.35; ctx.lineWidth = 1.8;
    ctx.beginPath(); ctx.moveTo(ox, oy); ctx.quadraticCurveTo((ox + px) / 2, Math.min(oy, py) - 24, px, py); ctx.stroke();
    ctx.globalAlpha = 0.25; ctx.fillStyle = col;
    ctx.beginPath(); ctx.arc(px, py, 14, 0, Math.PI * 2); ctx.fill();
    ctx.globalAlpha = 1;
    ctx.beginPath(); ctx.arc(px, py, 7, 0, Math.PI * 2); ctx.fill();
    ctx.fillStyle = cssVar("--text"); ctx.font = "bold 14px Consolas, monospace"; ctx.textAlign = "left";
    ctx.fillText(`${n.country} ${Math.round(n.best)}ms`, px + 11, py + 5);
    WORLD_HITBOXES.push({ x: px, y: py, r: 18, country: n.country });
  }
  ctx.fillStyle = cssVar("--muted"); ctx.font = "bold 15px Segoe UI, sans-serif"; ctx.textAlign = "left";
  ctx.fillText(`WORLD LATENCY MAP — ${byCountry.size} Reachable Countries (Click any node to filter scanner)`, 14, 24);
}

// 6. 24-Hour Port Reachability Heatmap
function drawHeatmap(history) {
  const c = document.getElementById("heatmapCanvas");
  if (!c) return;
  const ctx = c.getContext("2d");
  const w = c.width, h = c.height;
  ctx.clearRect(0, 0, w, h);
  const byPort = new Map();
  for (const rec of history || []) {
    const hr = rec.hour ?? 0;
    for (const [p, st] of Object.entries(rec.port_summary || {})) {
      if (!byPort.has(p)) byPort.set(p, new Map());
      const hm = byPort.get(p);
      if (!hm.has(hr)) hm.set(hr, []);
      hm.get(hr).push((st.replied / Math.max(1, st.total)) * 100);
    }
  }
  const ports = [...byPort.keys()].sort((a, b) => Number(a) - Number(b)).slice(0, 7);
  if (!ports.length) {
    ctx.fillStyle = cssVar("--muted"); ctx.font = "17px Consolas, monospace"; ctx.textAlign = "center";
    ctx.fillText("Run scans at different hours to illuminate the 24-Hour Port Reachability Heatmap", w / 2, h / 2 + 6);
    return;
  }
  const leftW = 86, topH = 26;
  const cw = (w - leftW - 14) / 24, ch = Math.min(28, (h - topH - 10) / ports.length);
  ctx.font = "bold 13px Consolas, monospace"; ctx.textAlign = "center";
  ctx.fillStyle = cssVar("--muted");
  for (let hr = 0; hr < 24; hr++) ctx.fillText(String(hr).padStart(2, "0"), leftW + hr * cw + cw / 2, 18);

  ports.forEach((p, ri) => {
    const y = topH + ri * ch;
    ctx.fillStyle = cssVar("--text"); ctx.textAlign = "left";
    ctx.fillText(`wg:${p}`, 10, y + ch * 0.68);
    const hm = byPort.get(p);
    for (let hr = 0; hr < 24; hr++) {
      const vals = hm.get(hr);
      const x = leftW + hr * cw + 2;
      let bg = cssVar("--card-alt"), fg = "#475569", txt = "-";
      if (vals && vals.length) {
        const avg = vals.reduce((a, b) => a + b, 0) / vals.length;
        txt = String(Math.round(avg));
        if (avg >= 60) { bg = "#0d3b26"; fg = cssVar("--accent"); }
        else if (avg >= 20) { bg = "#3d3a10"; fg = cssVar("--yellow"); }
        else if (avg > 0) { bg = "#422d0b"; fg = cssVar("--orange"); }
        else { bg = "#3b1219"; fg = cssVar("--red"); }
      }
      ctx.fillStyle = bg;
      ctx.beginPath(); ctx.roundRect(x, y + 2, cw - 4, ch - 4, 4); ctx.fill();
      ctx.fillStyle = fg; ctx.textAlign = "center";
      ctx.fillText(txt, x + (cw - 4) / 2, y + ch * 0.68);
    }
  });
}

// 7. Crisp QR Matrix Painter on Canvas
function paintQrOnCanvas(ctx, mat, x, y, size) {
  ctx.fillStyle = "#ffffff";
  ctx.beginPath(); ctx.roundRect(x, y, size, size, 10); ctx.fill();
  if (!mat || !mat.length) return;
  const n = mat.length, pad = size * 0.06, cell = (size - pad * 2) / n;
  ctx.fillStyle = "#000000";
  for (let r = 0; r < n; r++) {
    for (let c = 0; c < n; c++) {
      if (mat[r][c]) ctx.fillRect(x + pad + c * cell, y + pad + r * cell, cell + 0.35, cell + 0.35);
    }
  }
}

// 8. Dark Neon Server Share Card PNG (with QR & Alireza Derakhshani / @airezvm / @airezam watermark)
function renderShareCardCanvas(row, qrMat, ispName) {
  const c = document.createElement("canvas");
  c.width = 780; c.height = 400;
  const ctx = c.getContext("2d");
  const acc = cssVar("--accent"), blue = cssVar("--blue"), bg = cssVar("--bg"), card = cssVar("--card-alt");

  const g = ctx.createLinearGradient(0, 0, 780, 400);
  g.addColorStop(0, card); g.addColorStop(1, bg);
  ctx.fillStyle = g; ctx.strokeStyle = acc; ctx.lineWidth = 3;
  ctx.beginPath(); ctx.roundRect(2, 2, 776, 396, 18); ctx.fill(); ctx.stroke();

  ctx.fillStyle = acc; ctx.beginPath(); ctx.roundRect(24, 24, 6, 44, 3); ctx.fill();
  ctx.fillStyle = "#f8fafc"; ctx.font = "bold 22px Segoe UI, sans-serif";
  ctx.fillText((row.name || "Server").slice(0, 32), 42, 46);
  ctx.fillStyle = "#94a3b8"; ctx.font = "14px Consolas, monospace";
  ctx.fillText(`Endpoint: ${row.ip}:${row.port}  |  ISP: ${ispName || "Verified"}  |  MOS ${row.mos || 4.0}`, 42, 68);

  // Grade Ring
  const cx = 104, cy = 175, gr = 56;
  ctx.strokeStyle = "#1e293b"; ctx.lineWidth = 8;
  ctx.beginPath(); ctx.arc(cx, cy, gr, 0, Math.PI * 2); ctx.stroke();
  ctx.strokeStyle = acc;
  ctx.beginPath(); ctx.arc(cx, cy, gr, -Math.PI / 2, -Math.PI / 2 + Math.PI * 2 * Math.min(1, (row.score || 80) / 100)); ctx.stroke();
  ctx.fillStyle = acc; ctx.font = "bold 32px Segoe UI, sans-serif"; ctx.textAlign = "center";
  ctx.fillText(row.rank_grade || "S+", cx, cy + 4);
  ctx.fillStyle = "#e2e8f0"; ctx.font = "bold 14px Consolas, monospace";
  ctx.fillText(`${Math.round(row.score || 0)}/100`, cx, cy + 28);

  const metrics = [
    ["MIN PING", `${Math.round(row.ping_ms)} ms`, acc],
    ["P95 SPIKE", `${Math.round(row.p95_ms || row.avg_ms)} ms`, blue],
    ["JITTER", `${(row.jitter_ms || 0).toFixed(1)} ms`, "#fbbf24"],
    ["LOSS", `${Math.round(row.loss_pct || 0)}%`, row.loss_pct === 0 ? acc : "#fb923c"],
  ];
  ctx.textAlign = "left";
  metrics.forEach(([l, v, col], i) => {
    const bx = 192 + (i % 2) * 158, by = 108 + Math.floor(i / 2) * 74;
    ctx.fillStyle = "rgba(7,11,16,0.75)"; ctx.strokeStyle = "#1e293b"; ctx.lineWidth = 1.2;
    ctx.beginPath(); ctx.roundRect(bx, by, 146, 62, 10); ctx.fill(); ctx.stroke();
    ctx.fillStyle = "#94a3b8"; ctx.font = "bold 11px Segoe UI, sans-serif"; ctx.fillText(l, bx + 12, by + 22);
    ctx.fillStyle = col; ctx.font = "bold 20px Consolas, monospace"; ctx.fillText(v, bx + 12, by + 48);
  });

  paintQrOnCanvas(ctx, qrMat, 530, 32, 220);
  ctx.fillStyle = "#94a3b8"; ctx.font = "bold 12px Segoe UI, sans-serif"; ctx.textAlign = "center";
  ctx.fillText("Scan in WireGuard / AmneziaWG", 640, 272);

  // Bottom Watermark Footer
  ctx.fillStyle = "rgba(7,11,16,0.85)";
  ctx.beginPath(); ctx.roundRect(22, 336, 736, 44, 10); ctx.fill();
  ctx.fillStyle = acc; ctx.font = "bold 15px Segoe UI, sans-serif"; ctx.textAlign = "left";
  ctx.fillText("WG Scanner Ultimate v1.0 (Rust Edition)", 38, 364);
  ctx.fillStyle = "#e2e8f0"; ctx.textAlign = "right";
  ctx.fillText("Alireza Derakhshani  •  TG @airezvm  •  IG @airezam", 742, 364);
  return c;
}

// 9. Multi-Server QR Contact Sheet PNG (2x2 / 3x2 for Telegram)
function renderMultiQrCanvas(items, ispName) {
  const cols = items.length > 4 ? 3 : 2;
  const rowsN = Math.ceil(items.length / cols);
  const cw = 266, ch = 296;
  const c = document.createElement("canvas");
  c.width = cols * cw + 36; c.height = 76 + rowsN * ch + 56;
  const ctx = c.getContext("2d");
  const acc = cssVar("--accent");
  ctx.fillStyle = cssVar("--bg"); ctx.fillRect(0, 0, c.width, c.height);

  ctx.fillStyle = acc; ctx.font = "bold 20px Segoe UI, sans-serif";
  ctx.fillText(`WG SCANNER ULTIMATE v1.0 — TOP ${items.length} QR PACK`, 20, 36);
  ctx.fillStyle = "#94a3b8"; ctx.font = "13px Consolas, monospace";
  ctx.fillText(`ISP: ${ispName || "Verified"}  •  ${new Date().toLocaleString()}`, 20, 58);

  items.forEach(({ row, qr }, idx) => {
    const gr = Math.floor(idx / cols), gc = idx % cols;
    const x0 = 18 + gc * cw + 6, y0 = 76 + gr * ch + 6;
    ctx.fillStyle = cssVar("--card-alt"); ctx.strokeStyle = cssVar("--border"); ctx.lineWidth = 1.5;
    ctx.beginPath(); ctx.roundRect(x0, y0, cw - 12, ch - 12, 11); ctx.fill(); ctx.stroke();
    ctx.fillStyle = "#f8fafc"; ctx.font = "bold 14px Segoe UI, sans-serif";
    ctx.fillText(`#${idx + 1} ${(row.name || "").slice(0, 22)}`, x0 + 12, y0 + 24);
    ctx.fillStyle = acc; ctx.font = "bold 12px Consolas, monospace";
    ctx.fillText(`[${row.rank_grade}] ${Math.round(row.ping_ms)}ms • wg:${row.port} • MOS ${row.mos || 4.0}`, x0 + 12, y0 + 44);
    paintQrOnCanvas(ctx, qr, x0 + (cw - 12 - 196) / 2, y0 + 56, 196);
    ctx.fillStyle = "#94a3b8"; ctx.font = "11px Consolas, monospace"; ctx.textAlign = "center";
    ctx.fillText(`${row.ip}:${row.port}`, x0 + (cw - 12) / 2, y0 + ch - 22);
    ctx.textAlign = "left";
  });

  ctx.fillStyle = "rgba(15,23,36,0.9)";
  ctx.beginPath(); ctx.roundRect(18, c.height - 46, c.width - 36, 34, 8); ctx.fill();
  ctx.fillStyle = acc; ctx.font = "bold 14px Segoe UI, sans-serif"; ctx.textAlign = "center";
  ctx.fillText("Alireza Derakhshani  •  made with ❤️ by @airezvm  •  IG @airezam", c.width / 2, c.height - 24);
  return c;
}

// 10. ISP Daily Infographic Report Card PNG
function renderIspReportCanvas(scan, ispName) {
  const c = document.createElement("canvas");
  c.width = 780; c.height = 440;
  const ctx = c.getContext("2d");
  const acc = cssVar("--accent"), blue = cssVar("--blue");
  const g = ctx.createLinearGradient(0, 0, 780, 440);
  g.addColorStop(0, cssVar("--card-alt")); g.addColorStop(1, cssVar("--bg"));
  ctx.fillStyle = g; ctx.strokeStyle = acc; ctx.lineWidth = 2.5;
  ctx.beginPath(); ctx.roundRect(2, 2, 776, 436, 16); ctx.fill(); ctx.stroke();

  ctx.fillStyle = acc; ctx.font = "bold 22px Segoe UI, sans-serif";
  ctx.fillText(`ISP DAILY WIREGUARD REPORT — ${ispName}`, 26, 42);
  ctx.fillStyle = "#94a3b8"; ctx.font = "13px Consolas, monospace";
  const f = scan.forensics || {};
  ctx.fillText(`AWG: ${scan.awg_enabled ? "ON" : "OFF"}  |  Verified: ${f.verified || 0}  |  Locations: ${scan.reachable_locations || 0}  |  ${new Date().toLocaleString()}`, 26, 66);

  ctx.fillStyle = blue; ctx.font = "bold 13px Segoe UI, sans-serif";
  ctx.fillText("PORT REACHABILITY", 26, 102);
  (scan.ports || []).slice(0, 8).forEach((p, i) => {
    const st = (scan.port_stats || {})[p] || { replied: 0, total: 1 };
    const ratio = st.replied / Math.max(1, st.total);
    const y = 118 + i * 30;
    ctx.fillStyle = "#e2e8f0"; ctx.font = "bold 13px Consolas, monospace";
    ctx.fillText(`wg:${p}`, 26, y + 14);
    ctx.fillStyle = "#0b111b"; ctx.beginPath(); ctx.roundRect(104, y + 2, 174, 16, 4); ctx.fill();
    const col = ratio >= 0.4 ? acc : ratio > 0 ? "#fbbf24" : "#f43f5e";
    if (ratio > 0) { ctx.fillStyle = col; ctx.beginPath(); ctx.roundRect(104, y + 2, Math.max(6, 174 * ratio), 16, 4); ctx.fill(); }
    ctx.fillStyle = col;
    ctx.fillText(`${Math.round(ratio * 100)}% ${st.best_ms ? Math.round(st.best_ms) + "ms" : "DEAD"}`, 286, y + 14);
  });

  ctx.fillStyle = "rgba(7,11,16,0.75)"; ctx.strokeStyle = "#1e293b"; ctx.lineWidth = 1.2;
  ctx.beginPath(); ctx.roundRect(402, 88, 352, 276, 10); ctx.fill(); ctx.stroke();
  ctx.fillStyle = acc; ctx.font = "bold 13px Segoe UI, sans-serif";
  ctx.fillText("TOP 5 VERIFIED ENDPOINTS", 418, 112);
  (scan.rows || []).slice(0, 5).forEach((r, idx) => {
    const y = 142 + idx * 45;
    ctx.fillStyle = "#f8fafc"; ctx.font = "bold 14px Segoe UI, sans-serif";
    ctx.fillText(`#${idx + 1} ${(r.name || "").slice(0, 22)}`, 418, y);
    ctx.fillStyle = acc; ctx.font = "bold 13px Consolas, monospace"; ctx.textAlign = "right";
    ctx.fillText(`${Math.round(r.ping_ms)}ms [${r.rank_grade}]`, 740, y);
    ctx.textAlign = "left"; ctx.fillStyle = "#94a3b8"; ctx.font = "11.5px Consolas, monospace";
    ctx.fillText(`wg:${r.port} • P95 ${Math.round(r.p95_ms || r.avg_ms)}ms • MOS ${r.mos || 4.0} • Loss ${Math.round(r.loss_pct || 0)}%`, 418, y + 18);
  });

  ctx.fillStyle = "rgba(7,11,16,0.9)";
  ctx.beginPath(); ctx.roundRect(22, 382, 736, 40, 9); ctx.fill();
  ctx.fillStyle = acc; ctx.font = "bold 15px Segoe UI, sans-serif";
  ctx.fillText("WG Scanner Ultimate v1.0 (Rust Edition)", 38, 408);
  ctx.fillStyle = "#e2e8f0"; ctx.textAlign = "right";
  ctx.fillText("Alireza Derakhshani  •  TG @airezvm  •  IG @airezam", 742, 408);
  return c;
}
