#![allow(dead_code)]

use hmac::{Hmac, Mac};
use sha2::Sha256;

use crate::pzem::PowerReading;

type HmacSha256 = Hmac<Sha256>;

pub const FRAME_MAGIC: [u8; 2] = [0x4E, 0x4D]; // "NM"
pub const HEADER_LEN: usize = 14;
pub const MIC_LEN: usize = 4;
pub const MAX_PAYLOAD_LEN: usize = 24;
pub const MAX_FRAME_LEN: usize = HEADER_LEN + MAX_PAYLOAD_LEN + MIC_LEN; // 42 bytes max

pub const BROADCAST_NODE: u8 = 0xFF;
pub const DEFAULT_TTL: u8 = 4;

// --- Batch 3: Remote Provisioning (all payloads <= 24 bytes) ---
pub const REMOTE_CFG_LEN: usize = 84;
pub const REMOTE_CFG_CHUNK_LEN: usize = 18;
pub const REMOTE_CFG_CHUNKS: usize = 5; // 5 * 18 = 90 >= 84
pub const NODE_FLAG_CAN_RELAY: u8 = 0x01;

pub const CFG_ACK_OK: u8 = 0;
pub const CFG_ACK_BAD_PIN: u8 = 1;
pub const CFG_ACK_CONFLICT: u8 = 2;
pub const CFG_ACK_REV_MISMATCH: u8 = 3;
pub const CFG_ACK_INCOMPLETE: u8 = 4;
pub const CFG_ACK_BAD_CRC: u8 = 5;
pub const CFG_ACK_FLASH: u8 = 6;
pub const CFG_ACK_BUSY: u8 = 7;
pub const CFG_ACK_BAD_NAME: u8 = 8;
pub const CFG_ACK_BAD_KIND: u8 = 10;
pub const CFG_ACK_BAD_TARGET: u8 = 11;

pub const fn crc16_ccitt(data: &[u8]) -> u16 {
    let mut crc: u16 = 0xFFFF;
    let mut i = 0;
    while i < data.len() {
        crc ^= (data[i] as u16) << 8;
        let mut b = 0;
        while b < 8 {
            if (crc & 0x8000) != 0 {
                crc = (crc << 1) ^ 0x1021;
            } else {
                crc <<= 1;
            }
            b += 1;
        }
        i += 1;
    }
    crc
}

/// Returns the largest byte index <= `max_len` that ends on a valid UTF-8 char boundary.
pub fn truncate_utf8_len(bytes: &[u8], max_len: usize) -> usize {
    let mut end = bytes.len().min(max_len);
    while end > 0 && core::str::from_utf8(&bytes[..end]).is_err() {
        end -= 1;
    }
    end
}

#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Gesture {
    Single = 0x01,
    Double = 0x02,
    Long = 0x03,
}

impl Gesture {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0x01 => Some(Self::Single),
            0x02 => Some(Self::Double),
            0x03 => Some(Self::Long),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Payload {
    /// Toggle a binary endpoint (relay/light).
    Toggle,
    /// Set a binary endpoint explicitly (false = OFF, true = ON).
    SetBinary(bool),
    /// Momentary pulse output in milliseconds (e.g., gate/door strike).
    PulseMs(u16),
    /// Set a 0..=100% level (future PWM dimmer / fan speed / cover position).
    SetLevel(u8),
    /// Trigger a network-wide or group scene ID.
    Scene(u8),
    /// Button gesture emitted by a MomentaryInput endpoint.
    ButtonEvent(Gesture),
    /// Authoritative state report from an output endpoint (syncs wall LEDs).
    StateReport { on: bool, level: u8 },
    /// Request current state from target endpoint after a reboot.
    StateQuery,
    /// Generic scalar telemetry (sensor_type, scaled i32 value).
    Telemetry { sensor_type: u8, value: i32 },
    /// Packed 6-metric electrical reading from a PZEM-004T v4.0 endpoint.
    PowerReport(PowerReading),
    /// Probe whether a candidate node_id is already active on this mesh.
    IdProbe,
    /// Reply from a node confirming it owns its node_id.
    IdBusy,
    /// Broadcast request to open the 60s join window on mesh peers (seconds).
    PermitJoin(u8),
    /// Blink target node's GPIO8 in a distinct rapid strobe for `secs` seconds.
    Identify { secs: u8 },
    /// Compact node directory announcement (name truncated to 16 UTF-8 bytes).
    NodeInfo {
        flags: u8,
        relay_mask: u8,
        cfg_rev: u16,
        name_len: u8,
        name: [u8; 16],
    },
    /// Request remote node's 84-byte editable config blob in 5 chunks.
    CfgGet { req_id: u16 },
    /// One 18-byte chunk (`idx` 0..=4) of a remote config read response.
    CfgData {
        req_id: u16,
        cfg_rev: u16,
        idx: u8,
        data: [u8; REMOTE_CFG_CHUNK_LEN],
    },
    /// One 18-byte chunk (`idx` 0..=4) of a remote config write request.
    CfgSetChunk {
        req_id: u16,
        expected_rev: u16,
        idx: u8,
        data: [u8; REMOTE_CFG_CHUNK_LEN],
    },
    /// Broadcast probe asking mesh peers to reply with `NodeInfo`.
    NodeQuery,
    /// Commit staged remote config chunks if `expected_rev` and `crc16` match.
    CfgCommit {
        req_id: u16,
        expected_rev: u16,
        crc16: u16,
    },
    /// Acknowledgement for `CfgCommit` (sent before delayed reboot on `CFG_ACK_OK`).
    CfgAck {
        req_id: u16,
        status: u8,
        new_rev: u16,
        detail: u8,
    },
}

impl Payload {
    pub fn is_provisioning(&self) -> bool {
        matches!(
            self,
            Self::Identify { .. }
                | Self::NodeInfo { .. }
                | Self::CfgGet { .. }
                | Self::CfgData { .. }
                | Self::CfgSetChunk { .. }
                | Self::NodeQuery
                | Self::CfgCommit { .. }
                | Self::CfgAck { .. }
        )
    }

    pub fn encode(&self, out: &mut [u8; MAX_PAYLOAD_LEN]) -> usize {
        match *self {
            Self::Toggle => {
                out[0] = 0x01;
                1
            }
            Self::SetBinary(on) => {
                out[0] = 0x02;
                out[1] = on as u8;
                2
            }
            Self::PulseMs(ms) => {
                let b = ms.to_be_bytes();
                out[0] = 0x03;
                out[1] = b[0];
                out[2] = b[1];
                3
            }
            Self::SetLevel(lvl) => {
                out[0] = 0x04;
                out[1] = lvl.min(100);
                2
            }
            Self::Scene(scene_id) => {
                out[0] = 0x05;
                out[1] = scene_id;
                2
            }
            Self::ButtonEvent(gesture) => {
                out[0] = 0x10;
                out[1] = gesture as u8;
                2
            }
            Self::StateReport { on, level } => {
                out[0] = 0x20;
                out[1] = on as u8;
                out[2] = level;
                3
            }
            Self::StateQuery => {
                out[0] = 0x21;
                1
            }
            Self::Telemetry { sensor_type, value } => {
                let b = value.to_be_bytes();
                out[0] = 0x30;
                out[1] = sensor_type;
                out[2..6].copy_from_slice(&b);
                6
            }
            Self::PowerReport(reading) => {
                out[0] = 0x31;
                out[1..18].copy_from_slice(&reading.to_bytes());
                18
            }
            Self::IdProbe => {
                out[0] = 0x40;
                1
            }
            Self::IdBusy => {
                out[0] = 0x41;
                1
            }
            Self::PermitJoin(secs) => {
                out[0] = 0x42;
                out[1] = secs;
                2
            }
            Self::Identify { secs } => {
                out[0] = 0x50;
                out[1] = secs;
                2
            }
            Self::NodeInfo {
                flags,
                relay_mask,
                cfg_rev,
                name_len,
                name,
            } => {
                let rev = cfg_rev.to_be_bytes();
                let nlen = name_len.min(16);
                out[0] = 0x51;
                out[1] = flags;
                out[2] = relay_mask;
                out[3] = rev[0];
                out[4] = rev[1];
                out[5] = nlen;
                out[6..22].copy_from_slice(&name);
                22
            }
            Self::CfgGet { req_id } => {
                let r = req_id.to_be_bytes();
                out[0] = 0x52;
                out[1] = r[0];
                out[2] = r[1];
                3
            }
            Self::CfgData {
                req_id,
                cfg_rev,
                idx,
                data,
            } => {
                let r = req_id.to_be_bytes();
                let rev = cfg_rev.to_be_bytes();
                out[0] = 0x53;
                out[1] = r[0];
                out[2] = r[1];
                out[3] = rev[0];
                out[4] = rev[1];
                out[5] = idx;
                out[6..24].copy_from_slice(&data);
                24
            }
            Self::CfgSetChunk {
                req_id,
                expected_rev,
                idx,
                data,
            } => {
                let r = req_id.to_be_bytes();
                let rev = expected_rev.to_be_bytes();
                out[0] = 0x54;
                out[1] = r[0];
                out[2] = r[1];
                out[3] = rev[0];
                out[4] = rev[1];
                out[5] = idx;
                out[6..24].copy_from_slice(&data);
                24
            }
            Self::NodeQuery => {
                out[0] = 0x55;
                1
            }
            Self::CfgCommit {
                req_id,
                expected_rev,
                crc16,
            } => {
                let r = req_id.to_be_bytes();
                let rev = expected_rev.to_be_bytes();
                let c = crc16.to_be_bytes();
                out[0] = 0x56;
                out[1] = r[0];
                out[2] = r[1];
                out[3] = rev[0];
                out[4] = rev[1];
                out[5] = c[0];
                out[6] = c[1];
                7
            }
            Self::CfgAck {
                req_id,
                status,
                new_rev,
                detail,
            } => {
                let r = req_id.to_be_bytes();
                let rev = new_rev.to_be_bytes();
                out[0] = 0x57;
                out[1] = r[0];
                out[2] = r[1];
                out[3] = status;
                out[4] = rev[0];
                out[5] = rev[1];
                out[6] = detail;
                7
            }
        }
    }

    pub fn decode(buf: &[u8]) -> Option<Self> {
        let tag = *buf.first()?;
        match tag {
            0x01 => Some(Self::Toggle),
            0x02 => Some(Self::SetBinary(*buf.get(1)? != 0)),
            0x03 => {
                let ms = u16::from_be_bytes([*buf.get(1)?, *buf.get(2)?]);
                Some(Self::PulseMs(ms))
            }
            0x04 => Some(Self::SetLevel((*buf.get(1)?).min(100))),
            0x05 => Some(Self::Scene(*buf.get(1)?)),
            0x10 => Some(Self::ButtonEvent(Gesture::from_u8(*buf.get(1)?)?)),
            0x20 => Some(Self::StateReport {
                on: *buf.get(1)? != 0,
                level: *buf.get(2)?,
            }),
            0x21 => Some(Self::StateQuery),
            0x30 => {
                let sensor_type = *buf.get(1)?;
                let value = i32::from_be_bytes([
                    *buf.get(2)?,
                    *buf.get(3)?,
                    *buf.get(4)?,
                    *buf.get(5)?,
                ]);
                Some(Self::Telemetry { sensor_type, value })
            }
            0x31 => Some(Self::PowerReport(PowerReading::from_bytes(buf.get(1..18)?)?)),
            0x40 => Some(Self::IdProbe),
            0x41 => Some(Self::IdBusy),
            0x42 => Some(Self::PermitJoin(*buf.get(1)?)),
            0x50 => Some(Self::Identify { secs: *buf.get(1)? }),
            0x51 => {
                let slice = buf.get(1..22)?;
                let name_len = slice[4];
                if name_len > 16 {
                    return None;
                }
                let mut name = [0u8; 16];
                name.copy_from_slice(&slice[5..21]);
                Some(Self::NodeInfo {
                    flags: slice[0],
                    relay_mask: slice[1],
                    cfg_rev: u16::from_be_bytes([slice[2], slice[3]]),
                    name_len,
                    name,
                })
            }
            0x52 => {
                let req_id = u16::from_be_bytes([*buf.get(1)?, *buf.get(2)?]);
                Some(Self::CfgGet { req_id })
            }
            0x53 => {
                let slice = buf.get(1..24)?;
                let idx = slice[4];
                if idx as usize >= REMOTE_CFG_CHUNKS {
                    return None;
                }
                let mut data = [0u8; REMOTE_CFG_CHUNK_LEN];
                data.copy_from_slice(&slice[5..23]);
                Some(Self::CfgData {
                    req_id: u16::from_be_bytes([slice[0], slice[1]]),
                    cfg_rev: u16::from_be_bytes([slice[2], slice[3]]),
                    idx,
                    data,
                })
            }
            0x54 => {
                let slice = buf.get(1..24)?;
                let idx = slice[4];
                if idx as usize >= REMOTE_CFG_CHUNKS {
                    return None;
                }
                let mut data = [0u8; REMOTE_CFG_CHUNK_LEN];
                data.copy_from_slice(&slice[5..23]);
                Some(Self::CfgSetChunk {
                    req_id: u16::from_be_bytes([slice[0], slice[1]]),
                    expected_rev: u16::from_be_bytes([slice[2], slice[3]]),
                    idx,
                    data,
                })
            }
            0x55 => Some(Self::NodeQuery),
            0x56 => {
                let slice = buf.get(1..7)?;
                Some(Self::CfgCommit {
                    req_id: u16::from_be_bytes([slice[0], slice[1]]),
                    expected_rev: u16::from_be_bytes([slice[2], slice[3]]),
                    crc16: u16::from_be_bytes([slice[4], slice[5]]),
                })
            }
            0x57 => {
                let slice = buf.get(1..7)?;
                Some(Self::CfgAck {
                    req_id: u16::from_be_bytes([slice[0], slice[1]]),
                    status: slice[2],
                    new_rev: u16::from_be_bytes([slice[3], slice[4]]),
                    detail: slice[5],
                })
            }
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MeshFrame {
    pub net_id: u16,
    pub origin_id: u8,
    pub epoch: u8,     // Incremented on boot to block cross-reboot replay
    pub seq_num: u32,  // 24-bit monotonic counter
    pub ttl: u8,
    pub src_node: u8,
    pub src_ep: u8,
    pub dst_node: u8,
    pub dst_ep: u8,
    pub payload: Payload,
}

impl MeshFrame {
    /// 40-bit deduplication tuple packed into u64: (origin_id, epoch, 24-bit seq_num).
    pub fn dedup_key(&self) -> u64 {
        ((self.origin_id as u64) << 32)
            | ((self.epoch as u64) << 24)
            | ((self.seq_num & 0x00FF_FFFF) as u64)
    }

    /// Computes a 4-byte truncated HMAC-SHA256 tag over arbitrary bytes (used by UDP bridge beacons).
    pub fn sign_bytes(data: &[u8], net_key: &[u8; 16]) -> [u8; MIC_LEN] {
        let mut mac = HmacSha256::new_from_slice(net_key).expect("HMAC accepts 16-byte key");
        mac.update(data);
        let digest = mac.finalize().into_bytes();
        [digest[0], digest[1], digest[2], digest[3]]
    }

    /// Computes a 4-byte truncated HMAC-SHA256 over immutable fields (excluding mutable `ttl`).
    fn compute_mic(header_and_payload: &[u8], net_key: &[u8; 16]) -> [u8; MIC_LEN] {
        let mut mac = HmacSha256::new_from_slice(net_key).expect("HMAC accepts 16-byte key");
        // Skip byte 8 (`ttl`) because repeaters decrement `ttl` on each hop.
        mac.update(&header_and_payload[..8]);
        mac.update(&header_and_payload[9..]);
        let digest = mac.finalize().into_bytes();
        [digest[0], digest[1], digest[2], digest[3]]
    }

    pub fn encode(&self, net_key: &[u8; 16], out: &mut [u8; MAX_FRAME_LEN]) -> usize {
        let net = self.net_id.to_be_bytes();
        let seq = self.seq_num.to_be_bytes();

        let mut payload_buf = [0u8; MAX_PAYLOAD_LEN];
        let payload_len = self.payload.encode(&mut payload_buf);

        out[0] = FRAME_MAGIC[0];
        out[1] = FRAME_MAGIC[1];
        out[2] = net[0];
        out[3] = net[1];
        out[4] = self.origin_id;
        out[5] = self.epoch;
        out[6] = seq[1];
        out[7] = seq[2];
        out[8] = self.ttl;
        out[9] = seq[3];
        out[10] = self.src_node;
        out[11] = self.src_ep;
        out[12] = self.dst_node;
        out[13] = self.dst_ep;

        let body_end = HEADER_LEN + payload_len;
        out[HEADER_LEN..body_end].copy_from_slice(&payload_buf[..payload_len]);

        let mic = Self::compute_mic(&out[..body_end], net_key);
        out[body_end..body_end + MIC_LEN].copy_from_slice(&mic);

        body_end + MIC_LEN
    }

    pub fn decode(buf: &[u8], net_key: &[u8; 16]) -> Option<Self> {
        if buf.len() < HEADER_LEN + 1 + MIC_LEN || buf.len() > MAX_FRAME_LEN {
            return None;
        }
        if buf[0..2] != FRAME_MAGIC {
            return None;
        }

        let body_end = buf.len() - MIC_LEN;
        let expected_mic = Self::compute_mic(&buf[..body_end], net_key);
        if buf[body_end..] != expected_mic {
            return None;
        }

        let payload = Payload::decode(&buf[HEADER_LEN..body_end])?;

        Some(Self {
            net_id: u16::from_be_bytes([buf[2], buf[3]]),
            origin_id: buf[4],
            epoch: buf[5],
            seq_num: u32::from_be_bytes([0, buf[6], buf[7], buf[9]]),
            ttl: buf[8],
            src_node: buf[10],
            src_ep: buf[11],
            dst_node: buf[12],
            dst_ep: buf[13],
            payload,
        })
    }
}