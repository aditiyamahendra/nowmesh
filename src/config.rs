#![allow(dead_code)]

use serde::{Deserialize, Serialize};

use crate::portal::{PortalConfig, PortalEndpoint, PortalEndpointKind};
use crate::pzem::DEFAULT_PZEM_ADDR;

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
    /// PZEM-004T v4.0 AC power & energy meter over 3.3V UART Modbus-RTU.
    PowerMeter {
        tx_gpio: u8,
        rx_gpio: u8,
        modbus_addr: u8,
    },
    /// Standard latching wall rocker switch (toggles target on every debounced flip).
    RockerInput {
        switch_gpio: u8,
        target_node: u8,
        target_ep: u8,
    },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NodeConfig {
    pub node_id: u8,
    pub net_id: u16,
    pub net_key: [u8; 16],
    pub boot_epoch: u8,
    pub can_relay: bool,
    pub heartbeat_sec: u16,
    pub udp_bridge: bool,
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
            led_mode: LedMode::NightLocator,
            target_node: 2,
            target_ep: 1,
            double_press_scene: 1,
        };
        endpoints[1] = EndpointProfile::MomentaryInput {
            button_gpio: 4,
            led_gpio: 7,
            led_mode: LedMode::NightLocator,
            target_node: 3,
            target_ep: 1,
            double_press_scene: 1,
        };
        endpoints[2] = EndpointProfile::MomentaryInput {
            button_gpio: 5,
            led_gpio: 10,
            led_mode: LedMode::NightLocator,
            target_node: 4,
            target_ep: 1,
            double_press_scene: 1,
        };

        Self {
            node_id,
            net_id: 0x4E4D,
            net_key: *b"NowMeshDefaultK!",
            boot_epoch: 1,
            can_relay: true,
            heartbeat_sec: 30,
            udp_bridge: false,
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
            can_relay: true,
            heartbeat_sec: 30,
            udp_bridge: false,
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

    pub fn to_portal_config(&self) -> PortalConfig {
        let mut p = PortalConfig {
            net_id: self.net_id,
            node_id: self.node_id,
            net_key: self.net_key,
            can_relay: self.can_relay,
            heartbeat_sec: self.heartbeat_sec,
            udp_bridge: self.udp_bridge,
            wifi_ssid: [0; 32],
            wifi_ssid_len: 0,
            wifi_pass: [0; 64],
            wifi_pass_len: 0,
            mqtt_host: [0; 64],
            mqtt_host_len: 0,
            mqtt_port: self.mqtt_port,
            mqtt_user: [0; 32],
            mqtt_user_len: 0,
            mqtt_pass: [0; 32],
            mqtt_pass_len: 0,
            endpoints: [PortalEndpoint {
                kind: PortalEndpointKind::Unused,
                gpio: 255,
                rx_gpio: 255,
                led_gpio: 255,
                active_low: true,
                target_node: self.node_id,
                target_ep: 0,
            }; 8],
        };

        copy_to_arr(self.wifi_ssid.as_bytes(), &mut p.wifi_ssid, &mut p.wifi_ssid_len);
        copy_to_arr(self.wifi_pass.as_bytes(), &mut p.wifi_pass, &mut p.wifi_pass_len);
        copy_to_arr(self.mqtt_host.as_bytes(), &mut p.mqtt_host, &mut p.mqtt_host_len);
        copy_to_arr(self.mqtt_user.as_bytes(), &mut p.mqtt_user, &mut p.mqtt_user_len);
        copy_to_arr(self.mqtt_pass.as_bytes(), &mut p.mqtt_pass, &mut p.mqtt_pass_len);

        for (i, ep) in self.endpoints.iter().enumerate() {
            p.endpoints[i] = match *ep {
                EndpointProfile::Unused => PortalEndpoint {
                    kind: PortalEndpointKind::Unused,
                    gpio: 255,
                    rx_gpio: 255,
                    led_gpio: 255,
                    active_low: true,
                    target_node: self.node_id,
                    target_ep: 0,
                },
                EndpointProfile::MomentaryInput {
                    button_gpio,
                    led_gpio,
                    target_node,
                    target_ep,
                    ..
                } => PortalEndpoint {
                    kind: PortalEndpointKind::MomentaryInput,
                    gpio: button_gpio,
                    rx_gpio: 255,
                    led_gpio,
                    active_low: true,
                    target_node,
                    target_ep,
                },
                EndpointProfile::BinaryOutput {
                    relay_gpio,
                    active_low,
                    ..
                } => PortalEndpoint {
                    kind: PortalEndpointKind::BinaryOutput,
                    gpio: relay_gpio,
                    rx_gpio: 255,
                    led_gpio: 255,
                    active_low,
                    target_node: self.node_id,
                    target_ep: 0,
                },
                EndpointProfile::PowerMeter {
                    tx_gpio, rx_gpio, ..
                } => PortalEndpoint {
                    kind: PortalEndpointKind::PowerMeter,
                    gpio: tx_gpio,
                    rx_gpio,
                    led_gpio: 255,
                    active_low: true,
                    target_node: self.node_id,
                    target_ep: 0,
                },
                EndpointProfile::RockerInput {
                    switch_gpio,
                    target_node,
                    target_ep,
                } => PortalEndpoint {
                    kind: PortalEndpointKind::RockerInput,
                    gpio: switch_gpio,
                    rx_gpio: 255,
                    led_gpio: 255,
                    active_low: true,
                    target_node,
                    target_ep,
                },
            };
        }
        p
    }

    pub fn apply_portal_config(&mut self, p: &PortalConfig) {
        if p.net_id > 0 && p.net_id < 0xFFFF {
            self.net_id = p.net_id;
        }
        if p.node_id > 0 && p.node_id < 0xFF {
            self.node_id = p.node_id;
        }
        self.net_key = p.net_key;
        self.can_relay = p.can_relay;
        self.heartbeat_sec = p.heartbeat_sec;
        self.udp_bridge = p.udp_bridge;
        self.mqtt_port = p.mqtt_port;

        assign_hstr(&mut self.wifi_ssid, &p.wifi_ssid[..p.wifi_ssid_len as usize]);
        assign_hstr(&mut self.wifi_pass, &p.wifi_pass[..p.wifi_pass_len as usize]);
        assign_hstr(&mut self.mqtt_host, &p.mqtt_host[..p.mqtt_host_len as usize]);
        assign_hstr(&mut self.mqtt_user, &p.mqtt_user[..p.mqtt_user_len as usize]);
        assign_hstr(&mut self.mqtt_pass, &p.mqtt_pass[..p.mqtt_pass_len as usize]);

        for (i, pep) in p.endpoints.iter().enumerate() {
            let pin = pep.gpio;
            let t_node = if pep.target_node == 0 { self.node_id } else { pep.target_node };
            self.endpoints[i] = match pep.kind {
                PortalEndpointKind::Unused => EndpointProfile::Unused,
                PortalEndpointKind::MomentaryInput => match self.endpoints[i] {
                    EndpointProfile::MomentaryInput {
                        double_press_scene,
                        ..
                    } => EndpointProfile::MomentaryInput {
                        button_gpio: pin,
                        led_gpio: pep.led_gpio,
                        led_mode: LedMode::NightLocator,
                        target_node: t_node,
                        target_ep: pep.target_ep,
                        double_press_scene,
                    },
                    _ => EndpointProfile::MomentaryInput {
                        button_gpio: pin,
                        led_gpio: pep.led_gpio,
                        led_mode: LedMode::NightLocator,
                        target_node: t_node,
                        target_ep: pep.target_ep,
                        double_press_scene: 0,
                    },
                },
                PortalEndpointKind::BinaryOutput => match self.endpoints[i] {
                    EndpointProfile::BinaryOutput {
                        restore_mode,
                        pulse_ms,
                        ..
                    } => EndpointProfile::BinaryOutput {
                        relay_gpio: pin,
                        active_low: pep.active_low,
                        restore_mode,
                        pulse_ms,
                    },
                    _ => EndpointProfile::BinaryOutput {
                        relay_gpio: pin,
                        active_low: pep.active_low,
                        restore_mode: RestoreMode::AlwaysOff,
                        pulse_ms: 0,
                    },
                },
                PortalEndpointKind::PowerMeter => {
                    let tx = if pin == 255 { 4 } else { pin };
                    let rx = if pep.rx_gpio != 255 { pep.rx_gpio } else if tx == 4 { 5 } else { 4 };
                    EndpointProfile::PowerMeter {
                        tx_gpio: tx,
                        rx_gpio: rx,
                        modbus_addr: DEFAULT_PZEM_ADDR,
                    }
                }
                PortalEndpointKind::RockerInput => EndpointProfile::RockerInput {
                    switch_gpio: pin,
                    target_node: t_node,
                    target_ep: pep.target_ep,
                },
            };
        }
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

fn copy_to_arr(src: &[u8], dst: &mut [u8], len: &mut u8) {
    let n = src.len().min(dst.len());
    dst[..n].copy_from_slice(&src[..n]);
    *len = n as u8;
}

fn assign_hstr<const N: usize>(dst: &mut heapless::String<N>, bytes: &[u8]) {
    dst.clear();
    if let Ok(s) = core::str::from_utf8(bytes) {
        let _ = dst.push_str(s);
    }
}

pub const fn is_safe_gpio(pin: u8) -> bool {
    matches!(pin, 0 | 1 | 3 | 4 | 5 | 6 | 7 | 10 | 20 | 21 | 255)
}