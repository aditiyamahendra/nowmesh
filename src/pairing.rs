#![allow(dead_code)]

use embassy_time::Duration;
use esp_hal::rng::Rng;
use hmac::{Hmac, Mac};
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

pub const PAIR_MAGIC: [u8; 2] = [0x4E, 0x4A]; // "NJ"
pub const PAIR_VERSION: u8 = 1;

pub const MSG_JOIN_REQ: u8 = 0x01;
pub const MSG_JOIN_OFFER: u8 = 0x02;
pub const MSG_JOIN_CONFIRM: u8 = 0x03;

pub const REQ_LEN: usize = 40;
pub const OFFER_LEN: usize = 77;
pub const CONFIRM_LEN: usize = 26;
pub const CRED_LEN: usize = 20;
pub const MAX_PAIR_FRAME_LEN: usize = 80;

pub const JOIN_WINDOW_DURATION: Duration = Duration::from_secs(60);
pub const JOIN_PROBE_WAIT: Duration = Duration::from_millis(180);
pub const JOIN_CLIENT_DWELL: Duration = Duration::from_millis(2800);

#[derive(Clone, Copy, Debug)]
pub struct PairPacket {
    buf: [u8; MAX_PAIR_FRAME_LEN],
    len: usize,
}

impl PairPacket {
    pub fn as_bytes(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct JoinCredentials {
    pub net_id: u16,
    pub node_id: u8,
    pub wifi_channel: u8,
    pub net_key: [u8; 16],
}

#[derive(Clone, Copy, Debug)]
pub enum PairMsg {
    JoinReq {
        nonce: [u8; 4],
        joiner_pub: [u8; 32],
    },
    JoinOffer {
        nonce: [u8; 4],
        sponsor_pub: [u8; 32],
        sponsor_node_id: u8,
        ciphertext: [u8; CRED_LEN],
        tag: [u8; 16],
        raw: [u8; OFFER_LEN],
    },
    JoinConfirm {
        nonce: [u8; 4],
        accepted_node_id: u8,
        tag: [u8; 16],
        raw: [u8; CONFIRM_LEN],
    },
}

impl PairMsg {
    pub fn decode(buf: &[u8]) -> Option<Self> {
        if buf.len() < 4 || buf[0..2] != PAIR_MAGIC || buf[2] != PAIR_VERSION {
            return None;
        }
        match buf[3] {
            MSG_JOIN_REQ if buf.len() == REQ_LEN => {
                let mut nonce = [0u8; 4];
                let mut joiner_pub = [0u8; 32];
                nonce.copy_from_slice(&buf[4..8]);
                joiner_pub.copy_from_slice(&buf[8..40]);
                Some(Self::JoinReq { nonce, joiner_pub })
            }
            MSG_JOIN_OFFER if buf.len() == OFFER_LEN => {
                let mut nonce = [0u8; 4];
                let mut sponsor_pub = [0u8; 32];
                let mut ciphertext = [0u8; CRED_LEN];
                let mut tag = [0u8; 16];
                let mut raw = [0u8; OFFER_LEN];
                nonce.copy_from_slice(&buf[4..8]);
                sponsor_pub.copy_from_slice(&buf[8..40]);
                let sponsor_node_id = buf[40];
                ciphertext.copy_from_slice(&buf[41..61]);
                tag.copy_from_slice(&buf[61..77]);
                raw.copy_from_slice(buf);
                Some(Self::JoinOffer {
                    nonce,
                    sponsor_pub,
                    sponsor_node_id,
                    ciphertext,
                    tag,
                    raw,
                })
            }
            MSG_JOIN_CONFIRM if buf.len() == CONFIRM_LEN => {
                let mut nonce = [0u8; 4];
                let mut tag = [0u8; 16];
                let mut raw = [0u8; CONFIRM_LEN];
                nonce.copy_from_slice(&buf[4..8]);
                let accepted_node_id = buf[8];
                tag.copy_from_slice(&buf[10..26]);
                raw.copy_from_slice(buf);
                Some(Self::JoinConfirm {
                    nonce,
                    accepted_node_id,
                    tag,
                    raw,
                })
            }
            _ => None,
        }
    }
}

pub fn random_bytes<const N: usize>(rng: &Rng) -> [u8; N] {
    let mut out = [0u8; N];
    let mut i = 0;
    while i < N {
        let w = rng.random().to_le_bytes();
        let take = (N - i).min(4);
        out[i..i + take].copy_from_slice(&w[..take]);
        i += take;
    }
    out
}

pub fn build_req(nonce: [u8; 4], joiner_pub: &[u8; 32]) -> PairPacket {
    let mut buf = [0u8; MAX_PAIR_FRAME_LEN];
    buf[0..2].copy_from_slice(&PAIR_MAGIC);
    buf[2] = PAIR_VERSION;
    buf[3] = MSG_JOIN_REQ;
    buf[4..8].copy_from_slice(&nonce);
    buf[8..40].copy_from_slice(joiner_pub);
    PairPacket { buf, len: REQ_LEN }
}

pub fn build_offer(
    nonce: [u8; 4],
    joiner_pub: &[u8; 32],
    sponsor_priv: &[u8; 32],
    sponsor_node_id: u8,
    creds: &JoinCredentials,
) -> Option<(PairPacket, [u8; 32])> {
    let shared = x25519_shared(sponsor_priv, joiner_pub)?;
    let sponsor_pub = x25519_public(sponsor_priv);
    let (enc_key, mac_key) = derive_session_keys(&shared, &nonce, joiner_pub, &sponsor_pub);
    let stream = hmac_sha256(&enc_key, &[b"nowmesh-enc-v1"]);

    let mut plain = [0u8; CRED_LEN];
    plain[0..2].copy_from_slice(&creds.net_id.to_be_bytes());
    plain[2] = creds.node_id;
    plain[3] = creds.wifi_channel;
    plain[4..20].copy_from_slice(&creds.net_key);

    let mut buf = [0u8; MAX_PAIR_FRAME_LEN];
    buf[0..2].copy_from_slice(&PAIR_MAGIC);
    buf[2] = PAIR_VERSION;
    buf[3] = MSG_JOIN_OFFER;
    buf[4..8].copy_from_slice(&nonce);
    buf[8..40].copy_from_slice(&sponsor_pub);
    buf[40] = sponsor_node_id;
    for i in 0..CRED_LEN {
        buf[41 + i] = plain[i] ^ stream[i];
    }

    let tag_full = hmac_sha256(&mac_key, &[&buf[..61]]);
    buf[61..77].copy_from_slice(&tag_full[..16]);

    Some((PairPacket { buf, len: OFFER_LEN }, mac_key))
}

pub fn open_offer(
    joiner_priv: &[u8; 32],
    joiner_pub: &[u8; 32],
    expected_nonce: &[u8; 4],
    offer_nonce: &[u8; 4],
    sponsor_pub: &[u8; 32],
    ciphertext: &[u8; CRED_LEN],
    tag: &[u8; 16],
    raw: &[u8; OFFER_LEN],
) -> Option<(JoinCredentials, [u8; 32])> {
    if offer_nonce != expected_nonce {
        return None;
    }
    let shared = x25519_shared(joiner_priv, sponsor_pub)?;
    let (enc_key, mac_key) = derive_session_keys(&shared, offer_nonce, joiner_pub, sponsor_pub);

    let expected_tag = hmac_sha256(&mac_key, &[&raw[..61]]);
    if !ct_eq(&expected_tag[..16], tag) {
        return None;
    }

    let stream = hmac_sha256(&enc_key, &[b"nowmesh-enc-v1"]);
    let mut plain = [0u8; CRED_LEN];
    for i in 0..CRED_LEN {
        plain[i] = ciphertext[i] ^ stream[i];
    }

    let net_id = u16::from_be_bytes([plain[0], plain[1]]);
    let node_id = plain[2];
    let wifi_channel = plain[3];
    if net_id == 0 || net_id == 0xFFFF || node_id == 0 || node_id == 0xFF || !(1..=13).contains(&wifi_channel) {
        return None;
    }
    let mut net_key = [0u8; 16];
    net_key.copy_from_slice(&plain[4..20]);

    Some((
        JoinCredentials {
            net_id,
            node_id,
            wifi_channel,
            net_key,
        },
        mac_key,
    ))
}

pub fn build_confirm(nonce: [u8; 4], accepted_node_id: u8, mac_key: &[u8; 32]) -> PairPacket {
    let mut buf = [0u8; MAX_PAIR_FRAME_LEN];
    buf[0..2].copy_from_slice(&PAIR_MAGIC);
    buf[2] = PAIR_VERSION;
    buf[3] = MSG_JOIN_CONFIRM;
    buf[4..8].copy_from_slice(&nonce);
    buf[8] = accepted_node_id;
    buf[9] = 0;
    let tag_full = hmac_sha256(mac_key, &[&buf[..10]]);
    buf[10..26].copy_from_slice(&tag_full[..16]);
    PairPacket { buf, len: CONFIRM_LEN }
}

pub fn verify_confirm(raw: &[u8; CONFIRM_LEN], tag: &[u8; 16], mac_key: &[u8; 32]) -> bool {
    let expected = hmac_sha256(mac_key, &[&raw[..10]]);
    ct_eq(&expected[..16], tag)
}

fn derive_session_keys(
    shared: &[u8; 32],
    nonce: &[u8; 4],
    joiner_pub: &[u8; 32],
    sponsor_pub: &[u8; 32],
) -> ([u8; 32], [u8; 32]) {
    let prk = hmac_sha256(nonce, &[shared, joiner_pub, sponsor_pub]);
    let enc_key = hmac_sha256(&prk, &[b"nowmesh-join-enc-v1\x01"]);
    let mac_key = hmac_sha256(&prk, &[b"nowmesh-join-mac-v1\x02"]);
    (enc_key, mac_key)
}

fn hmac_sha256(key: &[u8], chunks: &[&[u8]]) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts any key size");
    for c in chunks {
        mac.update(c);
    }
    let digest = mac.finalize().into_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..a.len() {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

// --- Pure no_std RFC 7748 X25519 (TweetNaCl 16-limb i64 representation) ---

const BASEPOINT: [u8; 32] = {
    let mut b = [0u8; 32];
    b[0] = 9;
    b
};

const A24: [i64; 16] = [0xdb41, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

pub fn x25519_public(secret: &[u8; 32]) -> [u8; 32] {
    x25519(secret, &BASEPOINT)
}

/// Returns `None` if `peer_pub` produces the all-zero low-order shared secret.
pub fn x25519_shared(secret: &[u8; 32], peer_pub: &[u8; 32]) -> Option<[u8; 32]> {
    let out = x25519(secret, peer_pub);
    let mut acc = 0u8;
    for b in out {
        acc |= b;
    }
    if acc == 0 { None } else { Some(out) }
}

fn car25519(o: &mut [i64; 16]) {
    for i in 0..16 {
        o[i] += 1 << 16;
        let c = o[i] >> 16;
        if i < 15 {
            o[i + 1] += c - 1;
        } else {
            o[0] += 38 * (c - 1);
        }
        o[i] -= c << 16;
    }
}

fn sel25519(p: &mut [i64; 16], q: &mut [i64; 16], b: i64) {
    let c = !(b - 1);
    for i in 0..16 {
        let t = c & (p[i] ^ q[i]);
        p[i] ^= t;
        q[i] ^= t;
    }
}

fn unpack25519(n: &[u8; 32]) -> [i64; 16] {
    let mut o = [0i64; 16];
    for i in 0..16 {
        o[i] = (n[2 * i] as i64) + ((n[2 * i + 1] as i64) << 8);
    }
    o[15] &= 0x7fff;
    o
}

fn pack25519(n: &[i64; 16]) -> [u8; 32] {
    let mut t = *n;
    car25519(&mut t);
    car25519(&mut t);
    car25519(&mut t);
    let mut m = [0i64; 16];
    for _ in 0..2 {
        m[0] = t[0] - 0xffed;
        for i in 1..15 {
            m[i] = t[i] - 0xffff - ((m[i - 1] >> 16) & 1);
            m[i - 1] &= 0xffff;
        }
        m[15] = t[15] - 0x7fff - ((m[14] >> 16) & 1);
        let b = (m[15] >> 16) & 1;
        m[14] &= 0xffff;
        sel25519(&mut t, &mut m, 1 - b);
    }
    let mut o = [0u8; 32];
    for i in 0..16 {
        o[2 * i] = (t[i] & 0xff) as u8;
        o[2 * i + 1] = ((t[i] >> 8) & 0xff) as u8;
    }
    o
}

fn fe_add(a: &[i64; 16], b: &[i64; 16]) -> [i64; 16] {
    let mut o = [0i64; 16];
    for i in 0..16 {
        o[i] = a[i] + b[i];
    }
    o
}

fn fe_sub(a: &[i64; 16], b: &[i64; 16]) -> [i64; 16] {
    let mut o = [0i64; 16];
    for i in 0..16 {
        o[i] = a[i] - b[i];
    }
    o
}

fn fe_mul(a: &[i64; 16], b: &[i64; 16]) -> [i64; 16] {
    let mut t = [0i64; 31];
    for i in 0..16 {
        for j in 0..16 {
            t[i + j] += a[i] * b[j];
        }
    }
    for i in 0..15 {
        t[i] += 38 * t[i + 16];
    }
    let mut o = [0i64; 16];
    o.copy_from_slice(&t[..16]);
    car25519(&mut o);
    car25519(&mut o);
    o
}

fn fe_sq(a: &[i64; 16]) -> [i64; 16] {
    fe_mul(a, a)
}

fn fe_inv(input: &[i64; 16]) -> [i64; 16] {
    let mut c = *input;
    for a in (0..=253).rev() {
        c = fe_sq(&c);
        if a != 2 && a != 4 {
            c = fe_mul(&c, input);
        }
    }
    c
}

fn x25519(scalar: &[u8; 32], point: &[u8; 32]) -> [u8; 32] {
    let mut z = *scalar;
    z[31] = (z[31] & 127) | 64;
    z[0] &= 248;

    let x = unpack25519(point);
    let mut a = [0i64; 16];
    a[0] = 1;
    let mut b = x;
    let mut c = [0i64; 16];
    let mut d = [0i64; 16];
    d[0] = 1;

    for i in (0..=254).rev() {
        let r = ((z[i >> 3] >> (i & 7)) & 1) as i64;
        sel25519(&mut a, &mut b, r);
        sel25519(&mut c, &mut d, r);

        let e = fe_add(&a, &c);
        a = fe_sub(&a, &c);
        c = fe_add(&b, &d);
        b = fe_sub(&b, &d);
        d = fe_sq(&e);
        let f = fe_sq(&a);
        a = fe_mul(&c, &a);
        c = fe_mul(&b, &e);
        let e = fe_add(&a, &c);
        a = fe_sub(&a, &c);
        b = fe_sq(&a);
        c = fe_sub(&d, &f);
        a = fe_mul(&c, &A24);
        a = fe_add(&a, &d);
        c = fe_mul(&c, &a);
        a = fe_mul(&d, &f);
        d = fe_mul(&b, &x);
        b = fe_sq(&e);

        sel25519(&mut a, &mut b, r);
        sel25519(&mut c, &mut d, r);
    }

    c = fe_inv(&c);
    a = fe_mul(&a, &c);
    pack25519(&a)
}