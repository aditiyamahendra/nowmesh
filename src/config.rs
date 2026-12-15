#![allow(dead_code)]

use serde::{Deserialize, Serialize};

pub const MAX_ENDPOINTS: usize = 8;
pub const CONFIG_PARTITION_OFFSET: u32 = 0xC000;
const CONFIG_MAGIC: u32 = 0x4E4D_4346; // "NMCF"

const fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    let mut i = 0;
    while i < data.len() {
        crc ^= data[i] as u32;
        let mut bit = 0;
        while bit < 8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0xEDB8_8320;
            } else {
                crc >>= 1;
            }
            bit += 1;
        }
        i += 1;
    }
    !crc
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum LedMode {
    FollowState,  // LED ON when remote load is ON
    NightLocator, // LED ON when remote load is OFF
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum RestoreMode {
    AlwaysOff,
    AlwaysOn,
    RestoreLast,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum EndpointProfile {
    Unused,
    /// Momentary wall switch input paired with a synced status LED.
    MomentaryInput {
        button_gpio: u8,
        led_gpio: u8,
        led_mode: LedMode,
        target_node: u8,
        target_ep: u8,
        double_press_scene: u8, // 0 = disabled, 1..=254 = scene ID
    },
    /// Relay output exposed to Home Assistant and controllable via mesh.
    BinaryOutput {
        relay_gpio: u8,
        active_low: bool,
        restore_mode: RestoreMode,
        pulse_ms: u16, // 0 = standard latching relay, >0 = auto-off pulse
    },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NodeConfig {
    pub node_id: u8,
    pub net_id: u16,
    pub net_key: [u8; 16],
    pub boot_epoch: u8,
    pub wifi_channel: u8, // Fixed channel (1, 6, or 11) matching router
    pub wifi_ssid: heapless::String<32>,
    pub wifi_pass: heapless::String<64>,
    pub mqtt_host: heapless::String<64>,
    pub mqtt_port: u16,
    pub mqtt_user: heapless::String<32>,
    pub mqtt_pass: heapless::String<64>,
    pub device_name: heapless::String<32>,
    pub endpoints: [EndpointProfile; MAX_ENDPOINTS],
}

impl NodeConfig {
    /// Preset for your 3-gang tempered-glass Wall Controller (ESP32-C3 SuperMini).
    pub fn default_wall_controller_3g(node_id: u8) -> Self {
        let mut endpoints = [EndpointProfile::Unused; MAX_ENDPOINTS];
        endpoints[0] = EndpointProfile::MomentaryInput {
            button_gpio: 3,
            led_gpio: 6,
            led_mode: LedMode::FollowState,
            target_node: 2,
            target_ep: 1,
            double_press_scene: 1,
        };
        endpoints[1] = EndpointProfile::MomentaryInput {
            button_gpio: 4,
            led_gpio: 7,
            led_mode: LedMode::FollowState,
            target_node: 3,
            target_ep: 1,
            double_press_scene: 1,
        };
        endpoints[2] = EndpointProfile::MomentaryInput {
            button_gpio: 5,
            led_gpio: 10,
            led_mode: LedMode::FollowState,
            target_node: 4,
            target_ep: 1,
            double_press_scene: 1,
        };

        Self {
            node_id,
            net_id: 0x4E4D,
            net_key: *b"NowMeshDefaultK!",
            boot_epoch: 1,
            wifi_channel: 6,
            wifi_ssid: heapless::String::new(),
            wifi_pass: heapless::String::new(),
            mqtt_host: heapless::String::new(),
            mqtt_port: 1883,
            mqtt_user: heapless::String::new(),
            mqtt_pass: heapless::String::new(),
            device_name: heapless::String::try_from("Wall Switch 3G").unwrap_or_default(),
            endpoints,
        }
    }

    /// Preset for a 2-channel ceiling Relay Actuator (ESP32-C3 SuperMini).
    pub fn default_relay_actuator_2ch(node_id: u8) -> Self {
        let mut endpoints = [EndpointProfile::Unused; MAX_ENDPOINTS];
        endpoints[0] = EndpointProfile::BinaryOutput {
            relay_gpio: 3,
            active_low: true,
            restore_mode: RestoreMode::AlwaysOff,
            pulse_ms: 0,
        };
        endpoints[1] = EndpointProfile::BinaryOutput {
            relay_gpio: 4,
            active_low: true,
            restore_mode: RestoreMode::AlwaysOff,
            pulse_ms: 0,
        };

        Self {
            node_id,
            net_id: 0x4E4D,
            net_key: *b"NowMeshDefaultK!",
            boot_epoch: 1,
            wifi_channel: 6,
            wifi_ssid: heapless::String::new(),
            wifi_pass: heapless::String::new(),
            mqtt_host: heapless::String::new(),
            mqtt_port: 1883,
            mqtt_user: heapless::String::new(),
            mqtt_pass: heapless::String::new(),
            device_name: heapless::String::try_from("Ceiling Relay").unwrap_or_default(),
            endpoints,
        }
    }

    pub fn is_provisioned(&self) -> bool {
        self.node_id > 0 && self.node_id < 0xFF
    }

    /// Serializes config with a 4-byte magic header, 2-byte length, and trailing CRC-32.
    pub fn serialize_to_flash_buf<'a>(&self, buf: &'a mut [u8; 512]) -> Option<&'a [u8]> {
        let payload_len = postcard::to_slice(self, &mut buf[6..508]).ok()?.len();
        let len = payload_len as u16;
        buf[0..4].copy_from_slice(&CONFIG_MAGIC.to_be_bytes());
        buf[4..6].copy_from_slice(&len.to_be_bytes());

        let crc_offset = 6 + payload_len;
        let checksum = crc32_ieee(&buf[..crc_offset]);
        buf[crc_offset..crc_offset + 4].copy_from_slice(&checksum.to_be_bytes());
        let padded = (crc_offset + 7) & !3;
        buf[crc_offset + 4..padded].fill(0);
        Some(&buf[..padded])
    }

    pub fn save_to_flash<S: embedded_storage::nor_flash::NorFlash>(&self, flash: &mut S) -> Result<(), ()> {
        let mut buf = [0u8; 512];
        let encoded = self.serialize_to_flash_buf(&mut buf).ok_or(())?;
        flash.erase(CONFIG_PARTITION_OFFSET, CONFIG_PARTITION_OFFSET + 4096).map_err(|_| ())?;
        flash.write(CONFIG_PARTITION_OFFSET, encoded).map_err(|_| ())
    }

    /// Validates magic and CRC-32 before deserializing from flash bytes.
    pub fn deserialize_from_flash_buf(buf: &[u8]) -> Option<Self> {
        if buf.len() < 10 {
            return None;
        }
        let magic = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
        if magic != CONFIG_MAGIC {
            return None;
        }
        let len = u16::from_be_bytes([buf[4], buf[5]]) as usize;
        let crc_offset = 6 + len;
        if buf.len() < crc_offset + 4 {
            return None;
        }
        let expected_crc = u32::from_be_bytes([
            buf[crc_offset],
            buf[crc_offset + 1],
            buf[crc_offset + 2],
            buf[crc_offset + 3],
        ]);
        if crc32_ieee(&buf[..crc_offset]) != expected_crc {
            return None;
        }
        postcard::from_bytes(&buf[6..crc_offset]).ok()
    }
}