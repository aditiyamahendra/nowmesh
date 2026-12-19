#![allow(dead_code)]

use core::cell::{Cell, RefCell};

use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_sync::blocking_mutex::Mutex as BlockingMutex;
use embassy_sync::channel::Channel;
use embassy_time::{with_timeout, Duration, Instant, Timer};
use esp_storage::FlashStorage;
use log::info;

use crate::config::NodeConfig;
use crate::protocol::{
    crc16_ccitt, truncate_utf8_len, MeshFrame, Payload, CFG_ACK_BAD_CRC, CFG_ACK_BUSY,
    CFG_ACK_FLASH, CFG_ACK_INCOMPLETE, CFG_ACK_OK, CFG_ACK_REV_MISMATCH, REMOTE_CFG_CHUNKS,
    REMOTE_CFG_CHUNK_LEN, REMOTE_CFG_LEN,
};

pub const MAX_PEERS: usize = 16;
const STAGED_BUF_LEN: usize = REMOTE_CFG_CHUNKS * REMOTE_CFG_CHUNK_LEN; // 90
const FULL_CHUNK_MASK: u8 = (1u8 << REMOTE_CFG_CHUNKS) - 1; // 0x1F
const STAGE_TIMEOUT: Duration = Duration::from_secs(5);
const REPLY_WAIT_MS: u64 = 900;
const CHUNK_PACE_MS: u64 = 25;

/// Incoming provisioning requests routed to this node's responder task.
pub static PROV_RX_CH: Channel<CriticalSectionRawMutex, MeshFrame, 16> = Channel::new();
/// Incoming `CfgData` / `CfgAck` replies awaited by the portal HTTP controller.
pub static PROV_REPLY_CH: Channel<CriticalSectionRawMutex, MeshFrame, 16> = Channel::new();

static REQ_COUNTER: BlockingMutex<CriticalSectionRawMutex, Cell<u16>> =
    BlockingMutex::new(Cell::new(1));

pub fn seed_req_id(seed: u16) {
    let v = if seed == 0 { 1 } else { seed };
    REQ_COUNTER.lock(|c| c.set(v));
}

fn next_req_id() -> u16 {
    REQ_COUNTER.lock(|c| {
        let cur = c.get();
        let next = cur.wrapping_add(1);
        c.set(if next == 0 { 1 } else { next });
        if cur == 0 { 1 } else { cur }
    })
}

#[derive(Clone, Copy)]
struct PeerEntry {
    node_id: u8,
    flags: u8,
    relay_mask: u8,
    cfg_rev: u16,
    name: [u8; 16],
    name_len: u8,
    has_info: bool,
    last_seen_ms: u64,
}

impl PeerEntry {
    const EMPTY: Self = Self {
        node_id: 0,
        flags: 0,
        relay_mask: 0,
        cfg_rev: 0,
        name: [0; 16],
        name_len: 0,
        has_info: false,
        last_seen_ms: 0,
    };
}

#[derive(Clone, Copy)]
pub struct PeerSnapshot {
    pub node_id: u8,
    pub flags: u8,
    pub relay_mask: u8,
    pub cfg_rev: u16,
    pub name: [u8; 16],
    pub name_len: u8,
    pub has_info: bool,
    pub age_sec: u32,
}

impl PeerSnapshot {
    pub const EMPTY: Self = Self {
        node_id: 0,
        flags: 0,
        relay_mask: 0,
        cfg_rev: 0,
        name: [0; 16],
        name_len: 0,
        has_info: false,
        age_sec: 0,
    };
}

struct PeerTable {
    entries: [PeerEntry; MAX_PEERS],
}

impl PeerTable {
    const fn new() -> Self {
        Self {
            entries: [PeerEntry::EMPTY; MAX_PEERS],
        }
    }

    fn slot_for(&mut self, node_id: u8, now_ms: u64) -> usize {
        if let Some(idx) = self.entries.iter().position(|e| e.node_id == node_id) {
            return idx;
        }
        if let Some(idx) = self.entries.iter().position(|e| e.node_id == 0) {
            self.entries[idx] = PeerEntry {
                node_id,
                last_seen_ms: now_ms,
                ..PeerEntry::EMPTY
            };
            return idx;
        }
        let mut oldest_idx = 0usize;
        let mut oldest_ms = u64::MAX;
        for (i, e) in self.entries.iter().enumerate() {
            if e.last_seen_ms < oldest_ms {
                oldest_ms = e.last_seen_ms;
                oldest_idx = i;
            }
        }
        self.entries[oldest_idx] = PeerEntry {
            node_id,
            last_seen_ms: now_ms,
            ..PeerEntry::EMPTY
        };
        oldest_idx
    }
}

static PEERS: BlockingMutex<CriticalSectionRawMutex, RefCell<PeerTable>> =
    BlockingMutex::new(RefCell::new(PeerTable::new()));

pub fn touch_peer(node_id: u8) {
    if node_id == 0 || node_id == 255 {
        return;
    }
    let now_ms = Instant::now().as_millis();
    PEERS.lock(|cell| {
        let mut tbl = cell.borrow_mut();
        let idx = tbl.slot_for(node_id, now_ms);
        tbl.entries[idx].last_seen_ms = now_ms;
    });
}

fn blob_relay_mask(blob: &[u8; REMOTE_CFG_LEN]) -> u8 {
    let mut mask = 0u8;
    for i in 0..8 {
        if (blob[36 + i * 6] & 0x7F) == crate::portal::PortalEndpointKind::BinaryOutput as u8 {
            mask |= 1u8 << i;
        }
    }
    mask
}

pub fn update_peer_info(node_id: u8, flags: u8, relay_mask: u8, cfg_rev: u16, name: &[u8]) {
    if node_id == 0 || node_id == 255 {
        return;
    }
    let now_ms = Instant::now().as_millis();
    let len = truncate_utf8_len(name, 16);
    PEERS.lock(|cell| {
        let mut tbl = cell.borrow_mut();
        let idx = tbl.slot_for(node_id, now_ms);
        let e = &mut tbl.entries[idx];
        e.flags = flags;
        e.relay_mask = relay_mask;
        e.cfg_rev = cfg_rev;
        e.name = [0u8; 16];
        e.name[..len].copy_from_slice(&name[..len]);
        e.name_len = len as u8;
        e.has_info = true;
        e.last_seen_ms = now_ms;
    });
}

pub fn snapshot_peers(self_node_id: u8, out: &mut [PeerSnapshot; MAX_PEERS]) -> usize {
    let now_ms = Instant::now().as_millis();
    let mut n = 0usize;
    PEERS.lock(|cell| {
        let tbl = cell.borrow();
        for e in tbl.entries.iter() {
            if e.node_id == 0 || e.node_id == 255 || e.node_id == self_node_id {
                continue;
            }
            let age_ms = now_ms.saturating_sub(e.last_seen_ms);
            out[n] = PeerSnapshot {
                node_id: e.node_id,
                flags: e.flags,
                relay_mask: e.relay_mask,
                cfg_rev: e.cfg_rev,
                name: e.name,
                name_len: e.name_len,
                has_info: e.has_info,
                age_sec: (age_ms / 1000).min(u32::MAX as u64) as u32,
            };
            n += 1;
        }
    });
    out[..n].sort_unstable_by_key(|p| p.node_id);
    n
}

// --- Controller helpers (invoked from portal.rs) ---

pub async fn remote_query_nodes() {
    let _ = crate::send_prov_frame(crate::protocol::BROADCAST_NODE, Payload::NodeQuery).await;
}

pub async fn remote_identify(target_node: u8, secs: u8) -> bool {
    let s = secs.clamp(1, 30);
    crate::send_prov_frame(target_node, Payload::Identify { secs: s }).await
}

pub async fn remote_cfg_get(target_node: u8) -> Result<(u16, [u8; REMOTE_CFG_LEN]), &'static str> {
    while PROV_REPLY_CH.try_receive().is_ok() {}
    let req_id = next_req_id();
    let mut raw = [0u8; STAGED_BUF_LEN];
    let mut got_mask: u8 = 0;
    let mut rev: u16 = 0;

    for _attempt in 0..3 {
        if !crate::send_prov_frame(target_node, Payload::CfgGet { req_id }).await {
            return Err("TX_FAIL");
        }
        let deadline = Instant::now() + Duration::from_millis(REPLY_WAIT_MS);
        while got_mask != FULL_CHUNK_MASK {
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            let wait = deadline - now;
            match with_timeout(wait, PROV_REPLY_CH.receive()).await {
                Err(_) => break,
                Ok(frame) => {
                    if frame.origin_id != target_node {
                        continue;
                    }
                    if let Payload::CfgData {
                        req_id: r_id,
                        cfg_rev,
                        idx,
                        data,
                    } = frame.payload
                    {
                        if r_id != req_id || (idx as usize) >= REMOTE_CFG_CHUNKS {
                            continue;
                        }
                        if got_mask != 0 && rev != cfg_rev {
                            got_mask = 0;
                        }
                        rev = cfg_rev;
                        let start = (idx as usize) * REMOTE_CFG_CHUNK_LEN;
                        raw[start..start + REMOTE_CFG_CHUNK_LEN].copy_from_slice(&data);
                        got_mask |= 1u8 << idx;
                    }
                }
            }
        }
        if got_mask == FULL_CHUNK_MASK {
            let mut blob = [0u8; REMOTE_CFG_LEN];
            blob.copy_from_slice(&raw[..REMOTE_CFG_LEN]);
            if crc16_ccitt(&blob) == rev {
                let nlen = (blob[3] as usize).min(32);
                update_peer_info(target_node, blob[0], blob_relay_mask(&blob), rev, &blob[4..4 + nlen]);
                return Ok((rev, blob));
            }
            got_mask = 0;
        }
    }
    Err("TIMEOUT")
}

pub async fn remote_cfg_set(
    target_node: u8,
    expected_rev: u16,
    blob: &[u8; REMOTE_CFG_LEN],
) -> Result<(u8, u16, u8), &'static str> {
    while PROV_REPLY_CH.try_receive().is_ok() {}
    let req_id = next_req_id();
    let crc = crc16_ccitt(blob);
    let mut padded = [0u8; STAGED_BUF_LEN];
    padded[..REMOTE_CFG_LEN].copy_from_slice(blob);

    let mut send_mask: u8 = FULL_CHUNK_MASK;
    let mut bad_crc_retried = false;

    for _attempt in 0..4 {
        for idx in 0..REMOTE_CFG_CHUNKS {
            if (send_mask & (1u8 << idx)) == 0 {
                continue;
            }
            let start = idx * REMOTE_CFG_CHUNK_LEN;
            let mut data = [0u8; REMOTE_CFG_CHUNK_LEN];
            data.copy_from_slice(&padded[start..start + REMOTE_CFG_CHUNK_LEN]);
            if !crate::send_prov_frame(
                target_node,
                Payload::CfgSetChunk {
                    req_id,
                    expected_rev,
                    idx: idx as u8,
                    data,
                },
            )
            .await
            {
                return Err("TX_FAIL");
            }
            Timer::after(Duration::from_millis(CHUNK_PACE_MS)).await;
        }
        send_mask = 0;

        if !crate::send_prov_frame(
            target_node,
            Payload::CfgCommit {
                req_id,
                expected_rev,
                crc16: crc,
            },
        )
        .await
        {
            return Err("TX_FAIL");
        }

        let deadline = Instant::now() + Duration::from_millis(REPLY_WAIT_MS);
        let mut got_ack: Option<(u8, u16, u8)> = None;
        loop {
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            let wait = deadline - now;
            match with_timeout(wait, PROV_REPLY_CH.receive()).await {
                Err(_) => break,
                Ok(frame) => {
                    if frame.origin_id != target_node {
                        continue;
                    }
                    if let Payload::CfgAck {
                        req_id: a_id,
                        status,
                        new_rev,
                        detail,
                    } = frame.payload
                    {
                        if a_id == req_id {
                            got_ack = Some((status, new_rev, detail));
                            break;
                        }
                    }
                }
            }
        }

        match got_ack {
            Some((CFG_ACK_INCOMPLETE, _, missing)) => {
                let m = missing & FULL_CHUNK_MASK;
                send_mask = if m == 0 { FULL_CHUNK_MASK } else { m };
                continue;
            }
            Some((CFG_ACK_BAD_CRC, _, _)) if !bad_crc_retried => {
                bad_crc_retried = true;
                send_mask = FULL_CHUNK_MASK;
                continue;
            }
            Some((status, new_rev, detail)) => {
                if status == CFG_ACK_OK {
                    let nlen = (blob[3] as usize).min(32);
                    update_peer_info(target_node, blob[0], blob_relay_mask(&blob), new_rev, &blob[4..4 + nlen]);
                }
                return Ok((status, new_rev, detail));
            }
            None => {
                send_mask = 0;
            }
        }
    }
    Err("TIMEOUT")
}

pub fn ack_code_name(status: u8) -> &'static str {
    match status {
        CFG_ACK_OK => "OK",
        1 => "BAD_PIN",
        2 => "CONFLICT",
        3 => "REV_MISMATCH",
        4 => "INCOMPLETE",
        5 => "BAD_CRC",
        6 => "FLASH",
        7 => "BUSY",
        8 => "BAD_NAME",
        10 => "BAD_KIND",
        11 => "BAD_TARGET",
        _ => "ERROR",
    }
}

// --- Responder (runs inside portal_guard_task in mesh mode, and read-only in portal mode) ---

#[derive(Clone, Copy)]
struct StagingBuf {
    src_node: u8,
    req_id: u16,
    expected_rev: u16,
    got_mask: u8,
    data: [u8; STAGED_BUF_LEN],
    started_at: Instant,
}

#[derive(Clone, Copy)]
struct DedupEntry {
    src_node: u8,
    req_id: u16,
    status: u8,
    new_rev: u16,
    detail: u8,
}

impl DedupEntry {
    const EMPTY: Self = Self {
        src_node: 0,
        req_id: 0,
        status: 0,
        new_rev: 0,
        detail: 0,
    };
}

struct CfgTxJob {
    dst_node: u8,
    req_id: u16,
    cfg_rev: u16,
    padded: [u8; STAGED_BUF_LEN],
    next_idx: u8,
    next_at: Instant,
}

pub struct ProvResponder {
    stage: Option<StagingBuf>,
    dedup: [DedupEntry; 4],
    dedup_cursor: usize,
    tx_job: Option<CfgTxJob>,
    query_reply_at: Option<Instant>,
    next_beacon_at: Instant,
    reboot_at: Option<Instant>,
}

impl ProvResponder {
    pub fn new(initial_beacon_delay_ms: u64) -> Self {
        Self {
            stage: None,
            dedup: [DedupEntry::EMPTY; 4],
            dedup_cursor: 0,
            tx_job: None,
            query_reply_at: None,
            next_beacon_at: Instant::now() + Duration::from_millis(initial_beacon_delay_ms),
            reboot_at: None,
        }
    }

    fn find_dedup(&self, src_node: u8, req_id: u16) -> Option<DedupEntry> {
        self.dedup
            .iter()
            .copied()
            .find(|e| e.src_node == src_node && e.req_id == req_id)
    }

    fn record_dedup(&mut self, src_node: u8, req_id: u16, status: u8, new_rev: u16, detail: u8) {
        self.dedup[self.dedup_cursor] = DedupEntry {
            src_node,
            req_id,
            status,
            new_rev,
            detail,
        };
        self.dedup_cursor = (self.dedup_cursor + 1) % self.dedup.len();
    }

    pub async fn tick(
        &mut self,
        cfg: &mut NodeConfig,
        mut flash: Option<&mut FlashStorage<'static>>,
        rng_jitter_ms: u64,
        allow_beacon: bool,
    ) {
        let now = Instant::now();

        if let Some(deadline) = self.reboot_at {
            if now >= deadline {
                info!("Remote config rebooting now");
                esp_hal::system::software_reset();
            }
        }

        while let Ok(frame) = PROV_RX_CH.try_receive() {
            match frame.payload {
                Payload::NodeQuery => {
                    if self.query_reply_at.is_none() {
                        let jitter = 20 + (rng_jitter_ms % 100);
                        self.query_reply_at = Some(now + Duration::from_millis(jitter));
                    }
                }
                Payload::Identify { secs } => {
                    if frame.dst_node == cfg.node_id {
                        info!("Identify ({}s) from node {}", secs, frame.origin_id);
                        crate::trigger_led_identify(secs);
                    }
                }
                Payload::CfgGet { req_id } => {
                    if frame.dst_node == cfg.node_id {
                        let blob = cfg.encode_remote_cfg();
                        let rev = crc16_ccitt(&blob);
                        let mut padded = [0u8; STAGED_BUF_LEN];
                        padded[..REMOTE_CFG_LEN].copy_from_slice(&blob);
                        self.tx_job = Some(CfgTxJob {
                            dst_node: frame.origin_id,
                            req_id,
                            cfg_rev: rev,
                            padded,
                            next_idx: 0,
                            next_at: now,
                        });
                    }
                }
                Payload::CfgSetChunk {
                    req_id,
                    expected_rev,
                    idx,
                    data,
                } => {
                    if frame.dst_node != cfg.node_id || (idx as usize) >= REMOTE_CFG_CHUNKS {
                        continue;
                    }
                    if flash.is_none() || self.reboot_at.is_some() {
                        continue;
                    }
                    let replace = match self.stage {
                        None => true,
                        Some(st) => {
                            now.saturating_duration_since(st.started_at) >= STAGE_TIMEOUT
                                || st.src_node == frame.origin_id
                        }
                    };
                    if let Some(ref mut st) = self.stage {
                        if st.src_node == frame.origin_id
                            && st.req_id == req_id
                            && now.saturating_duration_since(st.started_at) < STAGE_TIMEOUT
                        {
                            let start = (idx as usize) * REMOTE_CFG_CHUNK_LEN;
                            st.data[start..start + REMOTE_CFG_CHUNK_LEN].copy_from_slice(&data);
                            st.got_mask |= 1u8 << idx;
                            continue;
                        }
                    }
                    if replace {
                        let mut buf = [0u8; STAGED_BUF_LEN];
                        let start = (idx as usize) * REMOTE_CFG_CHUNK_LEN;
                        buf[start..start + REMOTE_CFG_CHUNK_LEN].copy_from_slice(&data);
                        self.stage = Some(StagingBuf {
                            src_node: frame.origin_id,
                            req_id,
                            expected_rev,
                            got_mask: 1u8 << idx,
                            data: buf,
                            started_at: now,
                        });
                    }
                }
                Payload::CfgCommit {
                    req_id,
                    expected_rev,
                    crc16,
                } => {
                    if frame.dst_node != cfg.node_id {
                        continue;
                    }
                    let src = frame.origin_id;
                    if let Some(prev) = self.find_dedup(src, req_id) {
                        let _ = crate::send_prov_frame(
                            src,
                            Payload::CfgAck {
                                req_id,
                                status: prev.status,
                                new_rev: prev.new_rev,
                                detail: prev.detail,
                            },
                        )
                        .await;
                        continue;
                    }

                    let cur_rev = cfg.remote_cfg_rev();
                    if self.reboot_at.is_some() || flash.is_none() {
                        let _ = crate::send_prov_frame(
                            src,
                            Payload::CfgAck {
                                req_id,
                                status: CFG_ACK_BUSY,
                                new_rev: cur_rev,
                                detail: 0,
                            },
                        )
                        .await;
                        continue;
                    }

                    if expected_rev != cur_rev {
                        let _ = crate::send_prov_frame(
                            src,
                            Payload::CfgAck {
                                req_id,
                                status: CFG_ACK_REV_MISMATCH,
                                new_rev: cur_rev,
                                detail: 0,
                            },
                        )
                        .await;
                        continue;
                    }

                    let matching_stage = self.stage.filter(|st| {
                        st.src_node == src
                            && st.req_id == req_id
                            && now.saturating_duration_since(st.started_at) < STAGE_TIMEOUT
                    });
                    let Some(st) = matching_stage else {
                        let _ = crate::send_prov_frame(
                            src,
                            Payload::CfgAck {
                                req_id,
                                status: CFG_ACK_INCOMPLETE,
                                new_rev: cur_rev,
                                detail: FULL_CHUNK_MASK,
                            },
                        )
                        .await;
                        continue;
                    };

                    if st.got_mask != FULL_CHUNK_MASK {
                        let missing = (!st.got_mask) & FULL_CHUNK_MASK;
                        let _ = crate::send_prov_frame(
                            src,
                            Payload::CfgAck {
                                req_id,
                                status: CFG_ACK_INCOMPLETE,
                                new_rev: cur_rev,
                                detail: missing,
                            },
                        )
                        .await;
                        continue;
                    }

                    let mut blob = [0u8; REMOTE_CFG_LEN];
                    blob.copy_from_slice(&st.data[..REMOTE_CFG_LEN]);
                    if crc16_ccitt(&blob) != crc16 {
                        self.stage = None;
                        let _ = crate::send_prov_frame(
                            src,
                            Payload::CfgAck {
                                req_id,
                                status: CFG_ACK_BAD_CRC,
                                new_rev: cur_rev,
                                detail: 0,
                            },
                        )
                        .await;
                        continue;
                    }

                    let mut candidate = cfg.clone();
                    match candidate.validate_and_apply_remote_cfg(&blob) {
                        Err((status, detail)) => {
                            self.stage = None;
                            self.record_dedup(src, req_id, status, cur_rev, detail);
                            let _ = crate::send_prov_frame(
                                src,
                                Payload::CfgAck {
                                    req_id,
                                    status,
                                    new_rev: cur_rev,
                                    detail,
                                },
                            )
                            .await;
                        }
                        Ok(false) => {
                            self.stage = None;
                            self.record_dedup(src, req_id, CFG_ACK_OK, cur_rev, 1);
                            info!("Remote config from node {} unchanged; skipping flash write", src);
                            let _ = crate::send_prov_frame(
                                src,
                                Payload::CfgAck {
                                    req_id,
                                    status: CFG_ACK_OK,
                                    new_rev: cur_rev,
                                    detail: 1,
                                },
                            )
                            .await;
                        }
                        Ok(true) => {
                            let new_rev = candidate.remote_cfg_rev();
                            let saved = match flash.as_deref_mut() {
                                Some(f) => candidate.save_to_flash(f).is_ok(),
                                None => false,
                            };
                            self.stage = None;
                            if saved {
                                *cfg = candidate;
                                self.record_dedup(src, req_id, CFG_ACK_OK, new_rev, 0);
                                info!(
                                    "Remote config from node {} saved (rev {:04x}); rebooting in 600ms",
                                    src, new_rev
                                );
                                let _ = crate::send_prov_frame(
                                    src,
                                    Payload::CfgAck {
                                        req_id,
                                        status: CFG_ACK_OK,
                                        new_rev,
                                        detail: 0,
                                    },
                                )
                                .await;
                                self.reboot_at = Some(now + Duration::from_millis(600));
                            } else {
                                let _ = crate::send_prov_frame(
                                    src,
                                    Payload::CfgAck {
                                        req_id,
                                        status: CFG_ACK_FLASH,
                                        new_rev: cur_rev,
                                        detail: 0,
                                    },
                                )
                                .await;
                            }
                        }
                    }
                }
                _ => {}
            }
        }

        let mut job_done = false;
        if let Some(ref mut job) = self.tx_job {
            if now >= job.next_at {
                let idx = job.next_idx as usize;
                let start = idx * REMOTE_CFG_CHUNK_LEN;
                let mut data = [0u8; REMOTE_CFG_CHUNK_LEN];
                data.copy_from_slice(&job.padded[start..start + REMOTE_CFG_CHUNK_LEN]);
                let _ = crate::send_prov_frame(
                    job.dst_node,
                    Payload::CfgData {
                        req_id: job.req_id,
                        cfg_rev: job.cfg_rev,
                        idx: job.next_idx,
                        data,
                    },
                )
                .await;
                job.next_idx += 1;
                if job.next_idx as usize >= REMOTE_CFG_CHUNKS {
                    job_done = true;
                } else {
                    job.next_at = now + Duration::from_millis(CHUNK_PACE_MS);
                }
            }
        }
        if job_done {
            self.tx_job = None;
        }

        if let Some(at) = self.query_reply_at {
            if now >= at {
                self.query_reply_at = None;
                let _ = crate::send_prov_frame(
                    crate::protocol::BROADCAST_NODE,
                    cfg.node_info_payload(),
                )
                .await;
            }
        } else if allow_beacon && now >= self.next_beacon_at {
            let _ = crate::send_prov_frame(
                crate::protocol::BROADCAST_NODE,
                cfg.node_info_payload(),
            )
            .await;
            if cfg.heartbeat_sec > 0 {
                let interval = (cfg.heartbeat_sec as u64).max(15);
                self.next_beacon_at = now + Duration::from_secs(interval);
            } else {
                self.next_beacon_at = Instant::MAX;
            }
        }
    }
}
