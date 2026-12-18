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
}

impl Payload {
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