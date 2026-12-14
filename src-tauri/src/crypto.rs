use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use blake2::{
    digest::{consts::U16, consts::U32, Mac},
    Blake2s, Blake2sMac, Digest,
};
use chacha20poly1305::{
    aead::{Aead, Payload},
    ChaCha20Poly1305, KeyInit as AeadKeyInit, Nonce,
};
use rand::Rng;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};
use x25519_dalek::{PublicKey, StaticSecret};

use crate::constants::{AwgParams, CONSTRUCTION, IDENTIFIER, LABEL_MAC1, TAI64_EPOCH};

type Blake2s256 = Blake2s<U32>;
type Blake2sMac128 = Blake2sMac<U16>;

pub fn blake2s_hash(data: &[u8]) -> [u8; 32] {
    let mut h = Blake2s256::new();
    Digest::update(&mut h, data);
    let out = h.finalize();
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&out);
    arr
}

pub fn blake2s_mac(key: &[u8], data: &[u8]) -> [u8; 16] {
    let mut mac = <Blake2sMac128 as Mac>::new_from_slice(key).expect("BLAKE2s MAC key len");
    Mac::update(&mut mac, data);
    let out = mac.finalize().into_bytes();
    let mut arr = [0u8; 16];
    arr.copy_from_slice(&out);
    arr
}

/// Standard RFC 2104 HMAC-BLAKE2s256 (64-byte block size) for WireGuard Noise_IKpsk2 KDF.
pub fn hmac_blake2s(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut k_block = [0u8; 64];
    if key.len() > 64 {
        let kh = blake2s_hash(key);
        k_block[..32].copy_from_slice(&kh);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= k_block[i];
        opad[i] ^= k_block[i];
    }
    let mut inner = Blake2s256::new();
    Digest::update(&mut inner, ipad);
    Digest::update(&mut inner, data);
    let inner_out = inner.finalize();

    let mut outer = Blake2s256::new();
    Digest::update(&mut outer, opad);
    Digest::update(&mut outer, inner_out);
    let out = outer.finalize();
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&out);
    arr
}

pub fn kdf1(key: &[u8], data: &[u8]) -> [u8; 32] {
    let t0 = hmac_blake2s(key, data);
    hmac_blake2s(&t0, &[1u8])
}

pub fn kdf2(key: &[u8], data: &[u8]) -> ([u8; 32], [u8; 32]) {
    let t0 = hmac_blake2s(key, data);
    let t1 = hmac_blake2s(&t0, &[1u8]);
    let mut buf = [0u8; 33];
    buf[..32].copy_from_slice(&t1);
    buf[32] = 2u8;
    let t2 = hmac_blake2s(&t0, &buf);
    (t1, t2)
}

pub fn kdf3(key: &[u8], data: &[u8]) -> ([u8; 32], [u8; 32], [u8; 32]) {
    let t0 = hmac_blake2s(key, data);
    let t1 = hmac_blake2s(&t0, &[1u8]);
    let mut b2 = [0u8; 33];
    b2[..32].copy_from_slice(&t1);
    b2[32] = 2u8;
    let t2 = hmac_blake2s(&t0, &b2);
    let mut b3 = [0u8; 33];
    b3[..32].copy_from_slice(&t2);
    b3[32] = 3u8;
    let t3 = hmac_blake2s(&t0, &b3);
    (t1, t2, t3)
}

pub fn x25519_dh(priv_b: &[u8; 32], pub_b: &[u8; 32]) -> [u8; 32] {
    let secret = StaticSecret::from(*priv_b);
    let public = PublicKey::from(*pub_b);
    *secret.diffie_hellman(&public).as_bytes()
}

pub fn x25519_pubkey(priv_b: &[u8; 32]) -> [u8; 32] {
    let secret = StaticSecret::from(*priv_b);
    *PublicKey::from(&secret).as_bytes()
}

pub fn aead_encrypt(key: &[u8; 32], nonce: &[u8; 12], pt: &[u8], aad: &[u8]) -> Vec<u8> {
    let cipher = ChaCha20Poly1305::new(key.into());
    cipher
        .encrypt(Nonce::from_slice(nonce), Payload { msg: pt, aad })
        .expect("AEAD encrypt")
}

pub fn aead_decrypt(key: &[u8; 32], nonce: &[u8; 12], ct: &[u8], aad: &[u8]) -> Result<Vec<u8>, String> {
    let cipher = ChaCha20Poly1305::new(key.into());
    cipher
        .decrypt(Nonce::from_slice(nonce), Payload { msg: ct, aad })
        .map_err(|_| "Decryption failed (wrong password or corrupted data)".to_string())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeypairResult {
    pub privkey: String,
    pub pubkey: String,
    pub psk: String,
}

pub fn generate_wg_keypair() -> KeypairResult {
    let mut rng = rand::thread_rng();
    let mut priv_b = [0u8; 32];
    rng.fill(&mut priv_b);
    priv_b[0] &= 248;
    priv_b[31] = (priv_b[31] & 127) | 64;
    let pub_b = x25519_pubkey(&priv_b);
    let mut psk_b = [0u8; 32];
    rng.fill(&mut psk_b);
    KeypairResult {
        privkey: B64.encode(priv_b),
        pubkey: B64.encode(pub_b),
        psk: B64.encode(psk_b),
    }
}

pub fn derive_pubkey_from_priv(priv_b64: &str) -> Result<String, String> {
    let raw = B64
        .decode(priv_b64.trim())
        .map_err(|e| format!("Invalid Base64 PrivateKey: {e}"))?;
    if raw.len() != 32 {
        return Err(format!("Expected 32-byte key, got {}", raw.len()));
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&raw);
    Ok(B64.encode(x25519_pubkey(&arr)))
}

pub fn decode_key32(b64: &str) -> Result<[u8; 32], String> {
    let raw = B64
        .decode(b64.trim())
        .map_err(|e| format!("Base64 error: {e}"))?;
    if raw.len() != 32 {
        return Err(format!("Expected 32 bytes, got {}", raw.len()));
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&raw);
    Ok(arr)
}

pub fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u32; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let n = data.len() as f64;
    let mut ent = 0.0;
    for &c in &counts {
        if c > 0 {
            let p = c as f64 / n;
            ent -= p * p.log2();
        }
    }
    (ent * 1000.0).round() / 1000.0
}

pub fn render_cps_packet(template: &str, counter: u32) -> Vec<u8> {
    if template.trim().is_empty() {
        return Vec::new();
    }
    static CPS_RE: OnceLock<Regex> = OnceLock::new();
    let re = CPS_RE.get_or_init(|| Regex::new(r"(?i)<\s*([brtc])\s*([^>]*)>").unwrap());
    let mut out = Vec::new();
    let mut rng = rand::thread_rng();
    for cap in re.captures_iter(template) {
        let tag = cap[1].to_ascii_lowercase();
        let arg = cap[2].trim();
        match tag.as_str() {
            "b" => {
                let mut hx: String = arg
                    .trim_start_matches("0x")
                    .trim_start_matches("0X")
                    .chars()
                    .filter(|c| c.is_ascii_hexdigit())
                    .collect();
                if hx.len() % 2 == 1 {
                    hx.insert(0, '0');
                }
                if let Ok(bytes) = hex::decode(&hx) {
                    out.extend_from_slice(&bytes);
                }
            }
            "r" => {
                if let Ok(n) = arg.parse::<usize>() {
                    let n = n.clamp(1, 1200);
                    let mut buf = vec![0u8; n];
                    rng.fill(&mut buf[..]);
                    out.extend_from_slice(&buf);
                }
            }
            "t" => {
                let ts = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs() as u32;
                out.extend_from_slice(&ts.to_be_bytes());
            }
            "c" => {
                out.extend_from_slice(&counter.to_be_bytes());
            }
            _ => {}
        }
    }
    out
}

#[derive(Debug, Clone)]
pub struct AwgConfig {
    pub enabled: bool,
    pub jc: usize,
    pub jmin: usize,
    pub jmax: usize,
    pub s1: usize,
    pub s2: usize,
    pub h1: u32,
    pub h2: u32,
    pub h3: u32,
    pub h4: u32,
    pub i1: String,
}

impl Default for AwgConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            jc: 0,
            jmin: 0,
            jmax: 0,
            s1: 0,
            s2: 0,
            h1: 1,
            h2: 2,
            h3: 3,
            h4: 4,
            i1: String::new(),
        }
    }
}

impl AwgConfig {
    pub fn from_params(enabled: bool, p: &AwgParams) -> Self {
        if !enabled {
            return Self::default();
        }
        let jc = p.jc.trim().parse::<usize>().unwrap_or(0).min(12);
        let jmin = p.jmin.trim().parse::<usize>().unwrap_or(0).min(1200);
        let jmax = p.jmax.trim().parse::<usize>().unwrap_or(jmin).clamp(jmin, 1280);
        let s1 = p.s1.trim().parse::<usize>().unwrap_or(0).min(1132);
        let s2 = p.s2.trim().parse::<usize>().unwrap_or(0).min(1188);
        let h1 = p.h1.trim().parse::<u32>().unwrap_or(1);
        let h2 = p.h2.trim().parse::<u32>().unwrap_or(2);
        let h3 = p.h3.trim().parse::<u32>().unwrap_or(3);
        let h4 = p.h4.trim().parse::<u32>().unwrap_or(4);
        Self {
            enabled: true,
            jc,
            jmin,
            jmax,
            s1,
            s2,
            h1,
            h2,
            h3,
            h4,
            i1: p.i1.trim().to_string(),
        }
    }

    pub fn make_pre_packets(&self, counter: u32) -> Vec<Vec<u8>> {
        if !self.enabled {
            return Vec::new();
        }
        let mut out = Vec::new();
        if !self.i1.is_empty() {
            let cps = render_cps_packet(&self.i1, counter);
            if !cps.is_empty() {
                out.push(cps);
            }
        }
        if self.jc > 0 {
            let mut rng = rand::thread_rng();
            let lo = self.jmin.max(8);
            let hi = self.jmax.max(lo);
            for _ in 0..self.jc {
                let sz = rng.gen_range(lo..=hi);
                let mut pkt = vec![0u8; sz];
                rng.fill(&mut pkt[..]);
                out.push(pkt);
            }
        }
        out
    }

    /// Parses a WireGuard / AmneziaWG response packet.
    /// Returns Option<(sender_index_4b, kind: "handshake" | "cookie", body_slice)>
    pub fn parse_response<'a>(&self, data: &'a [u8]) -> Option<([u8; 4], &'static str, &'a [u8])> {
        let s2 = if self.enabled { self.s2 } else { 0 };
        let h2 = if self.enabled { self.h2.to_le_bytes() } else { 2u32.to_le_bytes() };
        let h3 = if self.enabled { self.h3.to_le_bytes() } else { 3u32.to_le_bytes() };

        if data.len() == 92 + s2 && data[s2..s2 + 4] == h2 {
            let mut idx = [0u8; 4];
            idx.copy_from_slice(&data[s2 + 8..s2 + 12]);
            return Some((idx, "handshake", &data[s2..s2 + 92]));
        }
        if data.len() == 64 && data[0..4] == h3 {
            let mut idx = [0u8; 4];
            idx.copy_from_slice(&data[4..8]);
            return Some((idx, "cookie", &data[0..64]));
        }
        // Standard fallback if server uses plain WG response
        if self.enabled && s2 == 0 && data.len() == 92 && data[0..4] == 2u32.to_le_bytes() {
            let mut idx = [0u8; 4];
            idx.copy_from_slice(&data[8..12]);
            return Some((idx, "handshake", &data[0..92]));
        }
        None
    }
}

#[derive(Debug, Clone)]
pub struct WgServerState {
    pub e_pub_b: [u8; 32],
    pub enc_static: Vec<u8>,
    pub hi_ts: [u8; 32],
    pub key_ts: [u8; 32],
    pub mac1_key: [u8; 32],
    pub ci_after_ss: [u8; 32],
    pub e_priv_b: [u8; 32],
    pub init_priv_b: [u8; 32],
    pub psk_b: [u8; 32],
}

pub fn precompute_server_state(
    init_priv_b: &[u8; 32],
    init_pub_b: &[u8; 32],
    resp_pub_b: &[u8; 32],
    psk_b: Option<[u8; 32]>,
) -> WgServerState {
    let mut rng = rand::thread_rng();
    let mut e_priv_b = [0u8; 32];
    rng.fill(&mut e_priv_b);
    e_priv_b[0] &= 248;
    e_priv_b[31] = (e_priv_b[31] & 127) | 64;
    precompute_server_state_with_ephem(init_priv_b, init_pub_b, resp_pub_b, psk_b, e_priv_b)
}

fn precompute_server_state_with_ephem(
    init_priv_b: &[u8; 32],
    init_pub_b: &[u8; 32],
    resp_pub_b: &[u8; 32],
    psk_b: Option<[u8; 32]>,
    e_priv_b: [u8; 32],
) -> WgServerState {
    let ci_base = blake2s_hash(CONSTRUCTION);
    let mut hi_in = Vec::with_capacity(64);
    hi_in.extend_from_slice(&ci_base);
    hi_in.extend_from_slice(IDENTIFIER);
    let hi_base = blake2s_hash(&hi_in);

    let mut tmp = Vec::with_capacity(80);
    tmp.extend_from_slice(&hi_base);
    tmp.extend_from_slice(resp_pub_b);
    let hi = blake2s_hash(&tmp);

    let e_pub_b = x25519_pubkey(&e_priv_b);

    let ci = kdf1(&ci_base, &e_pub_b);
    tmp.clear();
    tmp.extend_from_slice(&hi);
    tmp.extend_from_slice(&e_pub_b);
    let hi = blake2s_hash(&tmp);

    let es = x25519_dh(&e_priv_b, resp_pub_b);
    let (ci, key1) = kdf2(&ci, &es);
    let enc_static = aead_encrypt(&key1, &[0u8; 12], init_pub_b, &hi);
    tmp.clear();
    tmp.extend_from_slice(&hi);
    tmp.extend_from_slice(&enc_static);
    let hi_ts = blake2s_hash(&tmp);

    let ss = x25519_dh(init_priv_b, resp_pub_b);
    let (ci_after_ss, key_ts) = kdf2(&ci, &ss);

    tmp.clear();
    tmp.extend_from_slice(LABEL_MAC1);
    tmp.extend_from_slice(resp_pub_b);
    let mac1_key = blake2s_hash(&tmp);

    WgServerState {
        e_pub_b,
        enc_static,
        hi_ts,
        key_ts,
        mac1_key,
        ci_after_ss,
        e_priv_b,
        init_priv_b: *init_priv_b,
        psk_b: psk_b.unwrap_or([0u8; 32]),
    }
}

pub fn finish_initiation_with_hash(
    state: &WgServerState,
    sender_idx: [u8; 4],
    ts_ns: u128,
    awg: &AwgConfig,
) -> (Vec<u8>, [u8; 32]) {
    let secs = (ts_ns / 1_000_000_000) as u64;
    let nsecs = (ts_ns % 1_000_000_000) as u32;
    let mut tai64n = [0u8; 12];
    tai64n[0..8].copy_from_slice(&(TAI64_EPOCH + secs).to_be_bytes());
    tai64n[8..12].copy_from_slice(&nsecs.to_be_bytes());

    let enc_ts = aead_encrypt(&state.key_ts, &[0u8; 12], &tai64n, &state.hi_ts);
    let mut hi_buf = Vec::with_capacity(60);
    hi_buf.extend_from_slice(&state.hi_ts);
    hi_buf.extend_from_slice(&enc_ts);
    let hi_after_m1 = blake2s_hash(&hi_buf);

    let hdr = if awg.enabled {
        awg.h1.to_le_bytes()
    } else {
        1u32.to_le_bytes()
    };

    let mut msg_no_mac = Vec::with_capacity(116);
    msg_no_mac.extend_from_slice(&hdr);
    msg_no_mac.extend_from_slice(&sender_idx);
    msg_no_mac.extend_from_slice(&state.e_pub_b);
    msg_no_mac.extend_from_slice(&state.enc_static);
    msg_no_mac.extend_from_slice(&enc_ts);
    let mac1 = blake2s_mac(&state.mac1_key, &msg_no_mac);

    let s1 = if awg.enabled { awg.s1 } else { 0 };
    let mut pkt = Vec::with_capacity(s1 + 148);
    if s1 > 0 {
        let mut pad = vec![0u8; s1];
        rand::thread_rng().fill(&mut pad[..]);
        pkt.extend_from_slice(&pad);
    }
    pkt.extend_from_slice(&msg_no_mac);
    pkt.extend_from_slice(&mac1);
    pkt.extend_from_slice(&[0u8; 16]);
    (pkt, hi_after_m1)
}

/// Genuine WireGuard Noise_IKpsk2 Message-2 cryptographic verification!
/// Mathematically proves the 92-byte reply came from the real server holding resp_pub.
pub fn verify_handshake_response(
    state: &WgServerState,
    hi_after_m1: &[u8; 32],
    resp_body_92: &[u8],
) -> bool {
    if resp_body_92.len() != 92 {
        return false;
    }
    let mut e_resp = [0u8; 32];
    e_resp.copy_from_slice(&resp_body_92[12..44]);
    let enc_empty = &resp_body_92[44..60];

    let ci = kdf1(&state.ci_after_ss, &e_resp);
    let mut hi_buf = [0u8; 64];
    hi_buf[..32].copy_from_slice(hi_after_m1);
    hi_buf[32..].copy_from_slice(&e_resp);
    let hi = blake2s_hash(&hi_buf);

    let ee = x25519_dh(&state.e_priv_b, &e_resp);
    let ci = kdf1(&ci, &ee);
    let se = x25519_dh(&state.init_priv_b, &e_resp);
    let ci = kdf1(&ci, &se);
    let (_ci, tau, key) = kdf3(&ci, &state.psk_b);

    hi_buf[..32].copy_from_slice(&hi);
    hi_buf[32..].copy_from_slice(&tau);
    let hi = blake2s_hash(&hi_buf);

    match aead_decrypt(&key, &[0u8; 12], enc_empty, &hi) {
        Ok(pt) => pt.is_empty(),
        Err(_) => false,
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AwgStealthReport {
    pub score: i32,
    pub level: String,
    pub init_bytes: usize,
    pub init_entropy: f64,
    pub cps_bytes: usize,
    pub cps_entropy: f64,
    pub valid: bool,
    pub issues: Vec<String>,
}

pub fn analyze_awg_stealth(awg: &AwgConfig) -> AwgStealthReport {
    let mut issues = Vec::new();
    let mut score: i32 = 12;
    let mut cps_bytes = 0usize;
    let mut cps_entropy = 0.0f64;

    if awg.enabled {
        if awg.jc > 0 {
            score += (8 + awg.jc as i32 * 3).min(24);
        }
        if !awg.i1.is_empty() {
            let cps = render_cps_packet(&awg.i1, 0);
            if !cps.is_empty() {
                cps_bytes = cps.len();
                cps_entropy = shannon_entropy(&cps);
                score += 28;
            }
        }
        if awg.s1 > 0 {
            score += 18;
        }
        if awg.s2 > 0 {
            score += 6;
        }
        if awg.s1 > 0 && (awg.s1 + 56 == awg.s2) {
            issues.push("INVALID: S1 + 56 must NOT equal S2 (AmneziaWG packet size collision)!".into());
        }
        let hdrs: HashSet<u32> = [awg.h1, awg.h2, awg.h3, awg.h4].into_iter().collect();
        if hdrs.len() < 4 {
            issues.push("INVALID: H1, H2, H3, H4 must all be unique integers!".into());
        } else if [awg.h1, awg.h2, awg.h3, awg.h4].iter().any(|&h| h > 10) {
            score += 14;
        }
    }

    let s1 = if awg.enabled { awg.s1 } else { 0 };
    let mut sample = vec![0u8; s1 + 148];
    rand::thread_rng().fill(&mut sample[..]);
    let hdr = if awg.enabled { awg.h1.to_le_bytes() } else { 1u32.to_le_bytes() };
    sample[s1..s1 + 4].copy_from_slice(&hdr);
    let init_entropy = shannon_entropy(&sample);

    score = (score - issues.len() as i32 * 35).clamp(0, 100);
    let level = if score >= 75 {
        "STEALTH"
    } else if score >= 40 {
        "MODERATE"
    } else {
        "HIGH DPI RISK"
    }
    .to_string();

    AwgStealthReport {
        score,
        level,
        init_bytes: sample.len(),
        init_entropy,
        cps_bytes,
        cps_entropy,
        valid: issues.is_empty(),
        issues,
    }
}

pub fn generate_valid_awg_params(i1_template: Option<&str>) -> AwgParams {
    let mut rng = rand::thread_rng();
    let jc = rng.gen_range(4..=7);
    let jmin = rng.gen_range(40..=60);
    let jmax = rng.gen_range((jmin + 30)..=140);
    let s1 = rng.gen_range(18..=120);
    let mut s2 = rng.gen_range(18..=120);
    while s1 + 56 == s2 {
        s2 = rng.gen_range(18..=120);
    }
    let mut hdrs = HashSet::new();
    while hdrs.len() < 4 {
        hdrs.insert(rng.gen_range(100_000u32..=2_000_000_000u32));
    }
    let mut v: Vec<u32> = hdrs.into_iter().collect();
    v.sort_unstable();
    AwgParams {
        jc: jc.to_string(),
        jmin: jmin.to_string(),
        jmax: jmax.to_string(),
        s1: s1.to_string(),
        s2: s2.to_string(),
        h1: v[0].to_string(),
        h2: v[1].to_string(),
        h3: v[2].to_string(),
        h4: v[3].to_string(),
        i1: i1_template
            .filter(|s| !s.trim().is_empty())
            .unwrap_or("<b 0xc30000000108><r 8><b 0x08><r 8><b 0x00><r 48>")
            .to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn craft_genuine_msg2(m1_148: &[u8], srv_priv: &[u8; 32], psk: [u8; 32], h2: u32) -> Vec<u8> {
        let srv_pub = x25519_pubkey(srv_priv);
        let sender_idx = &m1_148[4..8];
        let mut e_init = [0u8; 32];
        e_init.copy_from_slice(&m1_148[8..40]);
        let enc_static = &m1_148[40..88];
        let enc_ts = &m1_148[88..116];

        let ci = blake2s_hash(CONSTRUCTION);
        let mut buf = Vec::new();
        buf.extend_from_slice(&ci);
        buf.extend_from_slice(IDENTIFIER);
        let hi = blake2s_hash(&buf);
        buf.clear();
        buf.extend_from_slice(&hi);
        buf.extend_from_slice(&srv_pub);
        let hi = blake2s_hash(&buf);

        let ci = kdf1(&ci, &e_init);
        buf.clear();
        buf.extend_from_slice(&hi);
        buf.extend_from_slice(&e_init);
        let hi = blake2s_hash(&buf);

        let (ci, k1) = kdf2(&ci, &x25519_dh(srv_priv, &e_init));
        let init_pub_v = aead_decrypt(&k1, &[0u8; 12], enc_static, &hi).unwrap();
        let mut init_pub = [0u8; 32];
        init_pub.copy_from_slice(&init_pub_v);
        buf.clear();
        buf.extend_from_slice(&hi);
        buf.extend_from_slice(enc_static);
        let hi = blake2s_hash(&buf);

        let (ci, k2) = kdf2(&ci, &x25519_dh(srv_priv, &init_pub));
        let _ = aead_decrypt(&k2, &[0u8; 12], enc_ts, &hi).unwrap();
        buf.clear();
        buf.extend_from_slice(&hi);
        buf.extend_from_slice(enc_ts);
        let hi = blake2s_hash(&buf);

        let mut e_resp_priv = [0u8; 32];
        rand::thread_rng().fill(&mut e_resp_priv);
        let e_resp_pub = x25519_pubkey(&e_resp_priv);
        let ci = kdf1(&ci, &e_resp_pub);
        buf.clear();
        buf.extend_from_slice(&hi);
        buf.extend_from_slice(&e_resp_pub);
        let hi = blake2s_hash(&buf);

        let ci = kdf1(&ci, &x25519_dh(&e_resp_priv, &e_init));
        let ci = kdf1(&ci, &x25519_dh(&e_resp_priv, &init_pub));
        let (_ci, tau, k3) = kdf3(&ci, &psk);
        buf.clear();
        buf.extend_from_slice(&hi);
        buf.extend_from_slice(&tau);
        let hi = blake2s_hash(&buf);
        let enc_empty = aead_encrypt(&k3, &[0u8; 12], &[], &hi);

        let mut out = Vec::with_capacity(92);
        out.extend_from_slice(&h2.to_le_bytes());
        out.extend_from_slice(&[9, 9, 9, 9]);
        out.extend_from_slice(sender_idx);
        out.extend_from_slice(&e_resp_pub);
        out.extend_from_slice(&enc_empty);
        out.extend_from_slice(&[0u8; 32]);
        out
    }

    #[test]
    fn test_noise_ikpsk2_genuine_and_spoofed() {
        let init = generate_wg_keypair();
        let srv = generate_wg_keypair();
        assert_eq!(derive_pubkey_from_priv(&init.privkey).unwrap(), init.pubkey);

        let init_priv = decode_key32(&init.privkey).unwrap();
        let init_pub = decode_key32(&init.pubkey).unwrap();
        let srv_priv = decode_key32(&srv.privkey).unwrap();
        let srv_pub = decode_key32(&srv.pubkey).unwrap();
        let psk = decode_key32(&init.psk).unwrap();

        let state = precompute_server_state(&init_priv, &init_pub, &srv_pub, Some(psk));
        let awg = AwgConfig::from_params(true, &generate_valid_awg_params(None));
        let (pkt, hi_m1) = finish_initiation_with_hash(&state, [1, 2, 3, 4], 1_700_000_000_000_000_000, &awg);
        assert_eq!(pkt.len(), 148 + awg.s1);

        let msg2 = craft_genuine_msg2(&pkt[awg.s1..], &srv_priv, psk, awg.h2);
        assert!(verify_handshake_response(&state, &hi_m1, &msg2));

        let mut spoofed = msg2.clone();
        spoofed[48] ^= 0xFF;
        assert!(!verify_handshake_response(&state, &hi_m1, &spoofed));
    }

    #[test]
    fn test_awg_stealth_validation() {
        let valid_p = generate_valid_awg_params(None);
        let rep = analyze_awg_stealth(&AwgConfig::from_params(true, &valid_p));
        assert!(rep.valid);
        assert!(rep.score >= 80);

        let bad = AwgConfig {
            enabled: true, jc: 3, jmin: 40, jmax: 70, s1: 20, s2: 76,
            h1: 5, h2: 5, h3: 6, h4: 7, i1: String::new(),
        };
        let rep_bad = analyze_awg_stealth(&bad);
        assert!(!rep_bad.valid);
        assert_eq!(rep_bad.issues.len(), 2);
    }

    #[test]
    fn test_independent_openssl_wireguard_kat_vectors() {
        // Independently computed with Node.js OpenSSL (X25519 + ChaCha20-Poly1305 + HMAC-BLAKE2s256) + RFC 7693 BLAKE2s
        let si_priv: [u8; 32] = hex::decode("1111111111111111111111111111111111111111111111111111111111111111").unwrap().try_into().unwrap();
        let sr_pub: [u8; 32] = hex::decode("0faa684ed28867b97f4a6a2dee5df8ce974e76b7018e3f22a1c4cf2678570f20").unwrap().try_into().unwrap();
        let ei_priv: [u8; 32] = hex::decode("3333333333333333333333333333333333333333333333333333333333333333").unwrap().try_into().unwrap();
        let psk: [u8; 32] = hex::decode("5555555555555555555555555555555555555555555555555555555555555555").unwrap().try_into().unwrap();
        let sender: [u8; 4] = [0x78, 0x56, 0x34, 0x12];
        let ts_ns: u128 = 1_765_700_000_123_456_789;
        let expected_msg1 = hex::decode("01000000785634127b0d47d93427f8311160781c7c733fd89f88970aef490d8aa0ee19a4cb8a1b1481e498317da959fba46669572516a5e6c021bfa620bb6c56ca0082e1feae14988c2c64d024c617734a263f76a008df04d0f94bad828ade68e699a440fba99675bae68bf8edf7c1724ab9a2be8b0d6aa8c3e82c9c5cbfe3befd208b7f00000000000000000000000000000000").unwrap();
        let msg2_nopsk = hex::decode("02000000efcdab9078563412ff2ee45601ec1b67310c7790404585ae697331eee1c1f8cf2419731c1fff3e6b9fc66e92860fa06ee027876c94467dd60c2f3d00f5e10bba69234f09683d589300000000000000000000000000000000").unwrap();
        let msg2_psk = hex::decode("02000000efcdab9078563412ff2ee45601ec1b67310c7790404585ae697331eee1c1f8cf2419731c1fff3e6bf784537cddcb22019944fd990a9d63580eb27d3a800426a957cba9a626ea6b0a00000000000000000000000000000000").unwrap();

        let si_pub = x25519_pubkey(&si_priv);
        let awg = AwgConfig::default();

        // 1. Without PSK: msg1 must match OpenSSL reference BIT-FOR-BIT across all 148 bytes!
        let st_nopsk = precompute_server_state_with_ephem(&si_priv, &si_pub, &sr_pub, None, ei_priv);
        let (pkt1, hi1) = finish_initiation_with_hash(&st_nopsk, sender, ts_ns, &awg);
        assert_eq!(pkt1, expected_msg1, "WireGuard Type-1 initiation packet must match OpenSSL spec byte-for-byte");
        assert!(verify_handshake_response(&st_nopsk, &hi1, &msg2_nopsk), "Must verify OpenSSL Message-2 (no PSK)");
        assert!(!verify_handshake_response(&st_nopsk, &hi1, &msg2_psk), "Must reject PSK Message-2 when no PSK configured");

        // 2. With PSK: must verify PSK Message-2 and reject non-PSK Message-2 or 1-bit tamper
        let st_psk = precompute_server_state_with_ephem(&si_priv, &si_pub, &sr_pub, Some(psk), ei_priv);
        let (pkt1_p, hi1_p) = finish_initiation_with_hash(&st_psk, sender, ts_ns, &awg);
        assert_eq!(pkt1_p, expected_msg1);
        assert!(verify_handshake_response(&st_psk, &hi1_p, &msg2_psk), "Must verify OpenSSL Message-2 (with PSK)");
        assert!(!verify_handshake_response(&st_psk, &hi1_p, &msg2_nopsk), "Must reject non-PSK Message-2 when PSK configured");

        let mut bitflip = msg2_psk.clone();
        bitflip[50] ^= 0x01;
        assert!(!verify_handshake_response(&st_psk, &hi1_p, &bitflip), "Single-bit tamper must fail AEAD verification");
    }
}
