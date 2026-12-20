#![allow(dead_code)]

use serde::{Deserialize, Serialize};

use crate::portal::{PortalConfig, PortalEndpoint, PortalEndpointKind};
use crate::protocol::{
    crc16_ccitt, truncate_utf8_len, CFG_ACK_BAD_KIND, CFG_ACK_BAD_NAME, CFG_ACK_BAD_PIN,
    CFG_ACK_BAD_TARGET, CFG_ACK_CONFLICT, NODE_FLAG_CAN_RELAY, REMOTE_CFG_LEN,
};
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

impl RestoreMode {
    pub const fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::AlwaysOn,
            2 => Self::RestoreLast,
            _ => Self::AlwaysOff,
        }
    }

    pub const fn to_u8(self) -> u8 {
        match self {
            Self::AlwaysOff => 0,
            Self::AlwaysOn => 1,
            Self::RestoreLast => 2,
        }
    }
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

    /// Clean config saved after joining via the ESP-NOW Join Window (no GPIOs claimed).
    pub fn blank_joined(node_id: u8, net_id: u16, net_key: [u8; 16], wifi_channel: u8) -> Self {
        Self {
            node_id,
            net_id,
            net_key,
            boot_epoch: 1,
            can_relay: true,
            heartbeat_sec: 30,
            udp_bridge: false,
            wifi_channel: if (1..=13).contains(&wifi_channel) { wifi_channel } else { 6 },
            wifi_ssid: heapless::String::new(),
            wifi_pass: heapless::String::new(),
            mqtt_host: heapless::String::new(),
            mqtt_port: 1883,
            mqtt_user: heapless::String::new(),
            mqtt_pass: heapless::String::new(),
            device_name: heapless::String::try_from("NowMesh Node").unwrap_or_default(),
            endpoints: [EndpointProfile::Unused; MAX_ENDPOINTS],
        }
    }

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
            wifi_channel: self.wifi_channel,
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
            device_name: [0; 32],
            device_name_len: 0,
            endpoints: [PortalEndpoint {
                kind: PortalEndpointKind::Unused,
                gpio: 255,
                rx_gpio: 255,
                led_gpio: 255,
                active_low: true,
                restore_mode: 0,
                target_node: self.node_id,
                target_ep: 0,
            }; 8],
        };

        copy_to_arr(self.wifi_ssid.as_bytes(), &mut p.wifi_ssid, &mut p.wifi_ssid_len);
        copy_to_arr(self.wifi_pass.as_bytes(), &mut p.wifi_pass, &mut p.wifi_pass_len);
        copy_to_arr(self.mqtt_host.as_bytes(), &mut p.mqtt_host, &mut p.mqtt_host_len);
        copy_to_arr(self.mqtt_user.as_bytes(), &mut p.mqtt_user, &mut p.mqtt_user_len);
        copy_to_arr(self.mqtt_pass.as_bytes(), &mut p.mqtt_pass, &mut p.mqtt_pass_len);
        copy_to_arr(self.device_name.as_bytes(), &mut p.device_name, &mut p.device_name_len);

        for (i, ep) in self.endpoints.iter().enumerate() {
            p.endpoints[i] = match *ep {
                EndpointProfile::Unused => PortalEndpoint {
                    kind: PortalEndpointKind::Unused,
                    gpio: 255,
                    rx_gpio: 255,
                    led_gpio: 255,
                    active_low: true,
                    restore_mode: 0,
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
                    restore_mode: 0,
                    target_node,
                    target_ep,
                },
                EndpointProfile::BinaryOutput {
                    relay_gpio,
                    active_low,
                    restore_mode,
                    ..
                } => PortalEndpoint {
                    kind: PortalEndpointKind::BinaryOutput,
                    gpio: relay_gpio,
                    rx_gpio: 255,
                    led_gpio: 255,
                    active_low,
                    restore_mode: restore_mode.to_u8(),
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
                    restore_mode: 0,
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
                    restore_mode: 0,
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
        if (1..=13).contains(&p.wifi_channel) {
            self.wifi_channel = p.wifi_channel;
        }
        self.mqtt_port = p.mqtt_port;

        assign_hstr(&mut self.wifi_ssid, &p.wifi_ssid[..p.wifi_ssid_len as usize]);
        assign_hstr(&mut self.wifi_pass, &p.wifi_pass[..p.wifi_pass_len as usize]);
        assign_hstr(&mut self.mqtt_host, &p.mqtt_host[..p.mqtt_host_len as usize]);
        assign_hstr(&mut self.mqtt_user, &p.mqtt_user[..p.mqtt_user_len as usize]);
        assign_hstr(&mut self.mqtt_pass, &p.mqtt_pass[..p.mqtt_pass_len as usize]);
        let dn_len = truncate_utf8_len(&p.device_name[..(p.device_name_len as usize).min(p.device_name.len())], 32);
        assign_hstr(&mut self.device_name, &p.device_name[..dn_len]);

        for (i, pep) in p.endpoints.iter().enumerate() {
            let pin = pep.gpio;
            let t_node = if pep.target_node == 0 { self.node_id } else { pep.target_node };
            self.endpoints[i] = match pep.kind {
                PortalEndpointKind::Unused => EndpointProfile::Unused,
                PortalEndpointKind::MomentaryInput => match self.endpoints[i] {
                    EndpointProfile::MomentaryInput {
                        led_mode,
                        double_press_scene,
                        ..
                    } => EndpointProfile::MomentaryInput {
                        button_gpio: pin,
                        led_gpio: pep.led_gpio,
                        led_mode,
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
                    EndpointProfile::BinaryOutput { pulse_ms, .. } => {
                        EndpointProfile::BinaryOutput {
                            relay_gpio: pin,
                            active_low: pep.active_low,
                            restore_mode: RestoreMode::from_u8(pep.restore_mode),
                            pulse_ms,
                        }
                    }
                    _ => EndpointProfile::BinaryOutput {
                        relay_gpio: pin,
                        active_low: pep.active_low,
                        restore_mode: RestoreMode::from_u8(pep.restore_mode),
                        pulse_ms: 0,
                    },
                },
                PortalEndpointKind::PowerMeter => {
                    let tx = if pin == 255 { 4 } else { pin };
                    let rx = if pep.rx_gpio != 255 { pep.rx_gpio } else if tx == 4 { 5 } else { 4 };
                    let modbus_addr = match self.endpoints[i] {
                        EndpointProfile::PowerMeter { modbus_addr, .. } => modbus_addr,
                        _ => DEFAULT_PZEM_ADDR,
                    };
                    EndpointProfile::PowerMeter {
                        tx_gpio: tx,
                        rx_gpio: rx,
                        modbus_addr,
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

    /// Packs the remotely editable subset (can_relay, heartbeat_sec, device_name, EP1..EP8).
    pub fn encode_remote_cfg(&self) -> [u8; REMOTE_CFG_LEN] {
        let mut out = [0u8; REMOTE_CFG_LEN];
        out[0] = if self.can_relay { NODE_FLAG_CAN_RELAY } else { 0 };
        out[1..3].copy_from_slice(&self.heartbeat_sec.to_be_bytes());
        let dn = self.device_name.as_bytes();
        let dn_len = truncate_utf8_len(dn, 32);
        out[3] = dn_len as u8;
        out[4..4 + dn_len].copy_from_slice(&dn[..dn_len]);

        let p = self.to_portal_config();
        for (i, ep) in p.endpoints.iter().enumerate() {
            let off = 36 + i * 6;
            let k = ep.kind as u8;
            let rst = if k == 2 { ep.restore_mode & 0x03 } else { 0 };
            out[off] = (k & 0x07) | (rst << 3) | if ep.active_low { 0x80 } else { 0 };
            out[off + 1] = ep.gpio;
            out[off + 2] = ep.rx_gpio;
            out[off + 3] = ep.led_gpio;
            out[off + 4] = ep.target_node;
            out[off + 5] = ep.target_ep;
        }
        out
    }

    pub fn remote_cfg_rev(&self) -> u16 {
        crc16_ccitt(&self.encode_remote_cfg())
    }

    pub fn relay_mask(&self) -> u8 {
        let mut mask = 0u8;
        for (i, ep) in self.endpoints.iter().enumerate().take(8) {
            if matches!(ep, EndpointProfile::BinaryOutput { .. }) {
                mask |= 1u8 << i;
            }
        }
        mask
    }

    /// Bitmask of non-pulsed `BinaryOutput` endpoints configured with `RestoreLast`.
    pub fn restore_last_mask(&self) -> u8 {
        let mut mask = 0u8;
        for (i, ep) in self.endpoints.iter().enumerate().take(8) {
            if matches!(
                ep,
                EndpointProfile::BinaryOutput {
                    restore_mode: RestoreMode::RestoreLast,
                    pulse_ms: 0,
                    ..
                }
            ) {
                mask |= 1u8 << i;
            }
        }
        mask
    }

    pub fn node_info_payload(&self) -> crate::protocol::Payload {
        let dn = self.device_name.as_bytes();
        let dn_len = truncate_utf8_len(dn, 16);
        let mut name = [0u8; 16];
        name[..dn_len].copy_from_slice(&dn[..dn_len]);
        crate::protocol::Payload::NodeInfo {
            flags: if self.can_relay { NODE_FLAG_CAN_RELAY } else { 0 },
            relay_mask: self.relay_mask(),
            cfg_rev: self.remote_cfg_rev(),
            name_len: dn_len as u8,
            name,
        }
    }

    /// Validates and merges a remote config blob into ONLY non-brickable fields.
    /// Never modifies net_id, net_key, wifi_channel, node_id, wifi_*, mqtt_*, or udp_bridge.
    /// Returns `Ok(changed)` or `Err((cfg_ack_status, detail_ep_1_to_8))`.
    pub fn validate_and_apply_remote_cfg(
        &mut self,
        blob: &[u8; REMOTE_CFG_LEN],
    ) -> Result<bool, (u8, u8)> {
        let can_relay = (blob[0] & NODE_FLAG_CAN_RELAY) != 0;
        let heartbeat_sec = u16::from_be_bytes([blob[1], blob[2]]);
        let name_len = blob[3] as usize;
        if name_len > 32 {
            return Err((CFG_ACK_BAD_NAME, 0));
        }
        let Ok(name_str) = core::str::from_utf8(&blob[4..4 + name_len]) else {
            return Err((CFG_ACK_BAD_NAME, 0));
        };
        if name_str
            .chars()
            .any(|c| c == '\r' || c == '\n' || c == '\0' || c == '|')
        {
            return Err((CFG_ACK_BAD_NAME, 0));
        }

        let mut portal_copy = self.to_portal_config();
        let mut used_mask: u32 = 0;

        for i in 0..MAX_ENDPOINTS {
            let ep_num = (i + 1) as u8;
            let off = 36 + i * 6;
            let raw_kind = blob[off] & 0x07;
            let raw_rst = (blob[off] >> 3) & 0x03;
            let active_low = (blob[off] & 0x80) != 0;
            if raw_kind > 4 || (blob[off] & 0x60) != 0 || raw_rst > 2 {
                return Err((CFG_ACK_BAD_KIND, ep_num));
            }
            let kind = PortalEndpointKind::from_u8(raw_kind);
            let gpio = blob[off + 1];
            let mut rx_gpio = blob[off + 2];
            let mut led_gpio = blob[off + 3];
            let mut target_node = blob[off + 4];
            let mut target_ep = blob[off + 5];

            if raw_kind == 0 {
                portal_copy.endpoints[i] = PortalEndpoint {
                    kind: PortalEndpointKind::Unused,
                    gpio: 255,
                    rx_gpio: 255,
                    led_gpio: 255,
                    active_low: true,
                    restore_mode: 0,
                    target_node: self.node_id,
                    target_ep: 0,
                };
                continue;
            }

            if !is_assigned_safe_gpio(gpio) {
                return Err((CFG_ACK_BAD_PIN, ep_num));
            }
            if (used_mask & (1u32 << gpio)) != 0 {
                return Err((CFG_ACK_CONFLICT, ep_num));
            }
            used_mask |= 1u32 << gpio;

            if raw_kind == 3 {
                if !is_assigned_safe_gpio(rx_gpio) {
                    return Err((CFG_ACK_BAD_PIN, ep_num));
                }
                if (used_mask & (1u32 << rx_gpio)) != 0 {
                    return Err((CFG_ACK_CONFLICT, ep_num));
                }
                used_mask |= 1u32 << rx_gpio;
            } else {
                rx_gpio = 255;
            }

            if raw_kind == 1 && led_gpio != 255 {
                if !is_assigned_safe_gpio(led_gpio) {
                    return Err((CFG_ACK_BAD_PIN, ep_num));
                }
                if (used_mask & (1u32 << led_gpio)) != 0 {
                    return Err((CFG_ACK_CONFLICT, ep_num));
                }
                used_mask |= 1u32 << led_gpio;
            } else if raw_kind != 1 {
                led_gpio = 255;
            }

            if raw_kind == 1 || raw_kind == 4 {
                if target_node == 255 || target_ep > MAX_ENDPOINTS as u8 {
                    return Err((CFG_ACK_BAD_TARGET, ep_num));
                }
                if target_node == 0 {
                    target_node = self.node_id;
                }
            } else {
                target_node = self.node_id;
                target_ep = 0;
            }

            let al = if raw_kind == 2 { active_low } else { true };
            let restore_mode = if raw_kind == 2 { raw_rst } else { 0 };
            portal_copy.endpoints[i] = PortalEndpoint {
                kind,
                gpio,
                rx_gpio,
                led_gpio,
                active_low: al,
                restore_mode,
                target_node,
                target_ep,
            };
        }

        let mut candidate = self.clone();
        let saved_node = candidate.node_id;
        let saved_net = candidate.net_id;
        let saved_key = candidate.net_key;
        let saved_ch = candidate.wifi_channel;
        let saved_udp = candidate.udp_bridge;
        let saved_ssid = candidate.wifi_ssid.clone();
        let saved_wpass = candidate.wifi_pass.clone();
        let saved_mhost = candidate.mqtt_host.clone();
        let saved_mport = candidate.mqtt_port;
        let saved_muser = candidate.mqtt_user.clone();
        let saved_mpass = candidate.mqtt_pass.clone();
        candidate.apply_portal_config(&portal_copy);
        candidate.node_id = saved_node;
        candidate.net_id = saved_net;
        candidate.net_key = saved_key;
        candidate.wifi_channel = saved_ch;
        candidate.can_relay = can_relay;
        candidate.heartbeat_sec = heartbeat_sec;
        candidate.udp_bridge = saved_udp;
        candidate.wifi_ssid = saved_ssid;
        candidate.wifi_pass = saved_wpass;
        candidate.mqtt_host = saved_mhost;
        candidate.mqtt_port = saved_mport;
        candidate.mqtt_user = saved_muser;
        candidate.mqtt_pass = saved_mpass;
        candidate.device_name.clear();
        let _ = candidate.device_name.push_str(name_str.trim());

        let changed = candidate.encode_remote_cfg() != self.encode_remote_cfg();
        if changed {
            *self = candidate;
        }
        Ok(changed)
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

pub const fn is_assigned_safe_gpio(pin: u8) -> bool {
    matches!(pin, 0 | 1 | 3 | 4 | 5 | 6 | 7 | 10 | 20 | 21)
}