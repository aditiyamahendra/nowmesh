#![no_std]
#![no_main]

extern crate alloc;

mod bridge;
mod config;
mod endpoints;
mod ha_mqtt;
mod mesh;
mod pairing;
mod portal;
mod portal_net;
mod portal_trigger;
mod protocol;
mod prov;
mod pzem;
mod relay_state;

use core::fmt::Write as _;
use core::net::Ipv4Addr;

use embassy_executor::Spawner;
use embassy_futures::select::{select, Either};
use embassy_net::{udp::PacketMetadata, Ipv4Cidr, StaticConfigV4};
use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_sync::channel::Channel;
use core::cell::Cell;
use embassy_sync::blocking_mutex::Mutex as BlockingMutex;
use embassy_sync::mutex::Mutex;
use embassy_sync::signal::Signal;
use embassy_time::{with_timeout, Duration, Instant, Timer};
use embedded_storage::{ReadStorage, Storage};
use esp_backtrace as _;
use esp_bootloader_esp_idf::esp_app_desc;
use esp_hal::clock::CpuClock;
use esp_hal::gpio::{AnyPin, Input, InputConfig, Level, Output, OutputConfig, Pull};
use esp_hal::rng::Rng;
use esp_hal::timer::timg::TimerGroup;
use esp_radio::esp_now::{
    EspNowReceiver, EspNowSender, EspNowWifiInterface, PeerInfo, BROADCAST_ADDRESS,
};
use esp_radio::wifi::{AccessPointConfig, ClientConfig, ModeConfig};
use esp_storage::FlashStorage;
use heapless::Vec;
use log::info;

use crate::bridge::UdpBridge;
use crate::config::{NodeConfig, CONFIG_PARTITION_OFFSET};
use crate::endpoints::{build_endpoints, EndpointEngine, OutboundCommand};
use crate::ha_mqtt::{ha_mqtt_task, mqtt_prov_task, net_task, MqttEvent, MQTT_EVENT_CH};
use crate::mesh::{MeshRouter, RouteAction};
use crate::portal::run_portal;
use crate::portal_trigger::{SwitchTrigger, POWER_CYCLE_CLEAR_DELAY, POWER_CYCLE_TARGET};
use crate::pairing::{
    build_confirm, build_offer, build_req, open_offer, random_bytes, verify_confirm,
    x25519_public, JoinCredentials, PairMsg, PairPacket, JOIN_CLIENT_DWELL,
    JOIN_PROBE_WAIT, JOIN_WINDOW_DURATION,
};
use crate::protocol::{MeshFrame, Payload, MAX_FRAME_LEN};
use crate::relay_state::RelayStateJournal;

esp_app_desc!();

pub static LOCAL_RX_CH: Channel<CriticalSectionRawMutex, MeshFrame, 16> = Channel::new();
/// Send `()` from any endpoint (5x rocker toggle / 5s momentary hold) or MQTT handler
/// to set `force_portal` and reboot cleanly into the Captive Portal.
pub static PORTAL_REQ_CH: Channel<CriticalSectionRawMutex, (), 1> = Channel::new();
/// Trigger `()` from a short BOOT press, button combo, or MQTT handler to open a 60s Join Window.
pub static JOIN_WINDOW_CH: Channel<CriticalSectionRawMutex, (), 1> = Channel::new();
static PAIR_RX_CH: Channel<CriticalSectionRawMutex, PairMsg, 4> = Channel::new();
static PAIR_TX_CH: Channel<CriticalSectionRawMutex, PairPacket, 4> = Channel::new();
static ID_BUSY_CH: Channel<CriticalSectionRawMutex, u8, 4> = Channel::new();
static PAIR_STOP_SIG: Signal<CriticalSectionRawMutex, ()> = Signal::new();

static MESH_TX_CH: Channel<CriticalSectionRawMutex, MeshFrame, 16> = Channel::new();
static BRIDGE_TX_CH: Channel<CriticalSectionRawMutex, MeshFrame, 16> = Channel::new();
static ROUTER: Mutex<CriticalSectionRawMutex, Option<MeshRouter>> = Mutex::new(None);

/// Last 4 KB sector inside the 16 KB `config` partition (0x0000c000 + 0x3000 = 0x0000f000).
/// Keeps portal-trigger state independent of `NodeConfig` serialization at `CONFIG_PARTITION_OFFSET`.
const PORTAL_STATE_OFFSET: u32 = CONFIG_PARTITION_OFFSET + 0x3000;
const PORTAL_STATE_MAGIC: [u8; 4] = *b"NMPT";
const PORTAL_STATE_VERSION: u8 = 1;

#[derive(Clone, Copy, PartialEq, Eq)]
struct PortalState {
    force_portal: bool,
    boot_cycle_count: u8,
}

impl PortalState {
    const EMPTY: Self = Self {
        force_portal: false,
        boot_cycle_count: 0,
    };

    fn load(flash: &mut FlashStorage<'static>) -> Self {
        let mut buf = [0u8; 8];
        if flash.read(PORTAL_STATE_OFFSET, &mut buf).is_ok()
            && buf[0..4] == PORTAL_STATE_MAGIC
            && buf[4] == PORTAL_STATE_VERSION
        {
            Self {
                force_portal: buf[5] != 0,
                boot_cycle_count: buf[6],
            }
        } else {
            Self::EMPTY
        }
    }

    fn save(self, flash: &mut FlashStorage<'static>) {
        let buf = [
            PORTAL_STATE_MAGIC[0],
            PORTAL_STATE_MAGIC[1],
            PORTAL_STATE_MAGIC[2],
            PORTAL_STATE_MAGIC[3],
            PORTAL_STATE_VERSION,
            u8::from(self.force_portal),
            self.boot_cycle_count,
            0,
        ];
        let _ = flash.write(PORTAL_STATE_OFFSET, &buf);
    }
}

fn load_and_bump_epoch(flash: &mut FlashStorage<'static>) -> (NodeConfig, bool) {
    let mut buf = [0u8; 512];
    if flash.read(CONFIG_PARTITION_OFFSET, &mut buf).is_ok() {
        if let Some(mut cfg) = NodeConfig::deserialize_from_flash_buf(&buf) {
            if cfg.is_provisioned() {
                cfg.boot_epoch = cfg.boot_epoch.wrapping_add(1).max(1);
                let _ = cfg.save_to_flash(flash);
                return (cfg, true);
            }
        }
    }
    (NodeConfig::default_wall_controller_3g(1), false)
}

fn set_tx_power_cap() {
    unsafe extern "C" {
        fn esp_wifi_set_max_tx_power(power: i8) -> i32;
    }
    let _tx_ret = unsafe { esp_wifi_set_max_tx_power(60) }; // 15 dBm (60 * 0.25 dBm)
    log::info!("Wi-Fi max TX power set to 15 dBm (raw=60), ret={}", _tx_ret);
}

#[esp_rtos::main]
async fn main(spawner: Spawner) {
    esp_println::logger::init_logger_from_env();

    let hal_cfg = esp_hal::Config::default().with_cpu_clock(CpuClock::max());
    let peripherals = esp_hal::init(hal_cfg);

    esp_alloc::heap_allocator!(size: 64 * 1024);

    let timg0 = TimerGroup::new(peripherals.TIMG0);
    let sw_int =
        esp_hal::interrupt::software::SoftwareInterruptControl::new(peripherals.SW_INTERRUPT);
    esp_rtos::start(timg0.timer0, sw_int.software_interrupt0);

    let mut flash = FlashStorage::new(peripherals.FLASH);
    let (mut cfg, provisioned) = load_and_bump_epoch(&mut flash);
    let rng = Rng::new();
    let status_led = Output::new(peripherals.GPIO8, Level::High, OutputConfig::default()); // active-LOW blue LED on SuperMini
    spawner.spawn(status_led_task(status_led)).expect("status_led");

    // Load persistent portal-trigger state (one-shot force flag + fast power-cycle counter)
    let mut portal_state = PortalState::load(&mut flash);
    let forced_portal = portal_state.force_portal;
    if forced_portal {
        portal_state = PortalState::EMPTY;
        portal_state.save(&mut flash);
    }

    // Hold GPIO9 (BOOT button) low for ~1.5s at startup (or boot unprovisioned) to open Captive Portal
    let boot_btn = Input::new(peripherals.GPIO9, InputConfig::default().with_pull(Pull::Up));
    let mut held_ms = 0u32;
    while boot_btn.is_low() && held_ms < 1500 {
        Timer::after(Duration::from_millis(50)).await;
        held_ms += 50;
    }

    let mut power_cycle_triggered = false;
    let mut clear_cycle_pending = false;
    let enter_portal = !provisioned || forced_portal || held_ms >= 1500;

    if enter_portal {
        if portal_state != PortalState::EMPTY {
            portal_state = PortalState::EMPTY;
            portal_state.save(&mut flash);
        }
    } else {
        let next_count = portal_state.boot_cycle_count.saturating_add(1);
        if next_count >= POWER_CYCLE_TARGET {
            portal_state = PortalState::EMPTY;
            portal_state.save(&mut flash);
            power_cycle_triggered = true;
        } else {
            portal_state.boot_cycle_count = next_count;
            portal_state.save(&mut flash);
            clear_cycle_pending = true;
        }
    }

    let radio_ctrl = alloc::boxed::Box::leak(alloc::boxed::Box::new(
        esp_radio::init().expect("Failed to initialize esp-radio"),
    ));
    let (mut wifi_ctrl, interfaces) =
        esp_radio::wifi::new(radio_ctrl, peripherals.WIFI, Default::default())
            .expect("Failed to create Wi-Fi controller");

    let mut esp_now_opt = Some(interfaces.esp_now);

    if !provisioned && !forced_portal && held_ms < 1500 && !power_cycle_triggered {
        set_led_base_mode(LED_SWEEPING);
        if let Some(creds) =
            run_join_client(&mut wifi_ctrl, esp_now_opt.take().unwrap(), &rng).await
        {
            let joined = NodeConfig::blank_joined(
                creds.node_id,
                creds.net_id,
                creds.net_key,
                creds.wifi_channel,
            );
            if joined.save_to_flash(&mut flash).is_ok() {
                info!(
                    "Joined mesh net={} node={} ch={}; rebooting",
                    creds.net_id, creds.node_id, creds.wifi_channel
                );
                set_led_mode(LED_PAIRED);
                Timer::after(Duration::from_millis(750)).await;
                esp_hal::system::software_reset();
            }
        }
        let _ = wifi_ctrl.stop();
        set_led_base_mode(LED_OFF);
        info!("No open sponsor found; falling back to Captive Portal");
    }

    if enter_portal || power_cycle_triggered {
        set_led_base_mode(LED_PORTAL);
        let reason = if !provisioned {
            "unprovisioned"
        } else if forced_portal {
            "runtime_trigger"
        } else if power_cycle_triggered {
            "power_cycle"
        } else {
            "boot_button"
        };

        let mut ssid = heapless::String::<24>::new();
        let _ = write!(ssid, "NowMesh-{:04X}", rng.random() as u16);
        info!(
            "Starting Captive Portal SoftAP '{}' on http://192.168.4.1/ (reason={})",
            ssid.as_str(),
            reason
        );

        let portal_ch = cfg.wifi_channel;
        let portal_node_id = cfg.node_id;
        let portal_net_key = cfg.net_key;

        let ap_cfg = AccessPointConfig::default()
            .with_ssid(alloc::string::String::from(ssid.as_str()))
            .with_channel(portal_ch);
        let sta_cfg = ClientConfig::default().with_channel(portal_ch);
        wifi_ctrl
            .set_config(&ModeConfig::ApSta(sta_cfg, ap_cfg))
            .expect("Failed to configure Wi-Fi SoftAP+STA");
        wifi_ctrl.start().expect("Failed to start Wi-Fi SoftAP+STA");
        set_tx_power_cap();

        crate::portal::set_portal_pair_state(false, 0, 0);
        spawner
            .spawn(portal_pair_bridge_task(provisioned))
            .expect("portal_pair_bridge");

        if provisioned {
            {
                let mut guard = ROUTER.lock().await;
                *guard = Some(MeshRouter::new(
                    cfg.node_id,
                    cfg.net_id,
                    cfg.boot_epoch,
                    cfg.can_relay,
                ));
            }
            if let Some(esp_now) = esp_now_opt.take() {
                let (manager, sender, receiver) = esp_now.split();
                let bcast_peer = PeerInfo {
                    interface: EspNowWifiInterface::Sta,
                    peer_address: BROADCAST_ADDRESS,
                    lmk: None,
                    channel: Some(portal_ch),
                    encrypt: false,
                };
                if manager.peer_exists(&BROADCAST_ADDRESS) {
                    manager
                        .modify_peer(bcast_peer)
                        .expect("Failed to update ESP-NOW broadcast peer");
                } else {
                    manager
                        .add_peer(bcast_peer)
                        .expect("Failed to register ESP-NOW broadcast peer");
                }
                spawner
                    .spawn(mesh_rx_task(receiver, portal_net_key, portal_node_id, rng, false))
                    .expect("portal_rx");
                spawner
                    .spawn(mesh_tx_task(sender, portal_net_key))
                    .expect("portal_tx");
                crate::prov::seed_req_id(rng.random() as u16);
                spawner
                    .spawn(pairing_sponsor_task(portal_ch, portal_net_key, rng))
                    .expect("portal_pairing");
                spawner
                    .spawn(portal_prov_responder_task(cfg.clone(), rng))
                    .expect("portal_prov");
                info!(
                    "Portal ESP-NOW sponsor ready on ch {} (Option A coexistence)",
                    portal_ch
                );
            }
        } else {
            info!("Portal pairing disabled on unprovisioned node");
        }

        let seed = ((rng.random() as u64) << 32) | (rng.random() as u64);
        let res = alloc::boxed::Box::leak(alloc::boxed::Box::new(
            embassy_net::StackResources::<4>::new(),
        ));
        let ap_net_cfg = embassy_net::Config::ipv4_static(StaticConfigV4 {
            address: Ipv4Cidr::new(Ipv4Addr::new(192, 168, 4, 1), 24),
            gateway: Some(Ipv4Addr::new(192, 168, 4, 1)),
            dns_servers: Default::default(),
        });
        let (stack, runner) = embassy_net::new(
            crate::portal_net::PortalNetDriver::new(interfaces.ap, [192, 168, 4, 1]),
            ap_net_cfg,
            res,
            seed,
        );
        spawner.spawn(portal_net_task(runner)).expect("ap_net");

        *crate::portal::PORTAL_WIFI_CTRL.lock().await = Some(wifi_ctrl);
        let portal_cfg = cfg.to_portal_config();
        run_portal(stack, portal_cfg, |updated| {
            cfg.apply_portal_config(updated);
            cfg.save_to_flash(&mut flash).is_ok()
        })
        .await;
    }

    let net_key = cfg.net_key;
    let bridge_enabled = cfg.udp_bridge && !cfg.wifi_ssid.is_empty();

    {
        let mut guard = ROUTER.lock().await;
        *guard = Some(MeshRouter::new(
            cfg.node_id,
            cfg.net_id,
            cfg.boot_epoch,
            cfg.can_relay,
        ));
    }

    let client_cfg = if cfg.wifi_ssid.is_empty() {
        ClientConfig::default().with_channel(cfg.wifi_channel)
    } else {
        ClientConfig::default()
            .with_ssid(alloc::string::String::from(cfg.wifi_ssid.as_str()))
            .with_password(alloc::string::String::from(cfg.wifi_pass.as_str()))
            .with_channel(cfg.wifi_channel)
    };
    wifi_ctrl
        .set_config(&ModeConfig::Client(client_cfg))
        .expect("Failed to configure Wi-Fi STA");
    wifi_ctrl.start().expect("Failed to start Wi-Fi radio");
    set_tx_power_cap();

    let esp_now = esp_now_opt.expect("esp_now already consumed");
    let (manager, sender, receiver) = esp_now.split();
    // NOWMESH_PEER_EXISTS_FIX_START
    let bcast_peer = PeerInfo {
        interface: EspNowWifiInterface::Sta,
        peer_address: BROADCAST_ADDRESS,
        lmk: None,
        channel: Some(cfg.wifi_channel),
        encrypt: false,
    };
    if manager.peer_exists(&BROADCAST_ADDRESS) {
        manager
            .modify_peer(bcast_peer)
            .expect("Failed to update ESP-NOW broadcast peer");
        log::info!("ESP-NOW broadcast peer already existed; updated");
    } else {
        manager
            .add_peer(bcast_peer)
            .expect("Failed to register ESP-NOW broadcast peer");
    }
    if cfg.wifi_ssid.is_empty() {
        if let Err(e) = manager.set_channel(cfg.wifi_channel) {
            log::warn!("set_channel({}) failed: {:?}", cfg.wifi_channel, e);
        }
    }
    // NOWMESH_PEER_EXISTS_FIX_END

    // Safe ESP32-C3 GPIOs (skipping strapping/flash pins)
    let pins: [Option<AnyPin<'static>>; 22] = [
        Some(peripherals.GPIO0.into()),
        Some(peripherals.GPIO1.into()),
        None, // GPIO2 strapping
        Some(peripherals.GPIO3.into()),
        Some(peripherals.GPIO4.into()),
        Some(peripherals.GPIO5.into()),
        Some(peripherals.GPIO6.into()),
        Some(peripherals.GPIO7.into()),
        None, // GPIO8 strapping / onboard LED
        None, // GPIO9 boot button
        Some(peripherals.GPIO10.into()),
        None, None, None, None, None, None, None, // GPIO11..=17 internal flash
        None, None, // GPIO18..=19 USB D-/D+
        Some(peripherals.GPIO20.into()),
        Some(peripherals.GPIO21.into()),
    ];

    let relay_journal = RelayStateJournal::load(&mut flash);
    let saved_relay_mask = relay_journal.last_mask();
    if cfg.restore_last_mask() != 0 {
        info!("Loaded relay state mask=0x{:02x}", saved_relay_mask);
    }
    let mut engine = build_endpoints(&cfg, pins, Some(peripherals.UART1), saved_relay_mask);
    if let Some(pm_runner) = engine.power_meter.take() {
        spawner
            .spawn(crate::endpoints::power_meter::power_meter_task(pm_runner))
            .expect("pzem");
    }
    let seed = ((rng.random() as u64) << 32) | (rng.random() as u64);
    let res = alloc::boxed::Box::leak(alloc::boxed::Box::new(
        embassy_net::StackResources::<6>::new(),
    ));
    let (stack, runner) = embassy_net::new(
        interfaces.sta,
        embassy_net::Config::dhcpv4(Default::default()),
        res,
        seed,
    );

    crate::prov::seed_req_id(rng.random() as u16);
    spawner
        .spawn(portal_guard_task(
            boot_btn,
            flash,
            relay_journal,
            clear_cycle_pending,
            cfg.clone(),
            rng,
        ))
        .expect("portal_guard");
    spawner
        .spawn(mesh_rx_task(receiver, net_key, cfg.node_id, rng, bridge_enabled))
        .expect("rx");
    spawner.spawn(mesh_tx_task(sender, net_key)).expect("tx");
    spawner
        .spawn(pairing_sponsor_task(cfg.wifi_channel, net_key, rng))
        .expect("pairing");
    spawner
        .spawn(board_io_task(engine, cfg.node_id, rng))
        .expect("io");
    spawner.spawn(net_task(runner)).expect("net");
    spawner
        .spawn(ha_mqtt_task(wifi_ctrl, stack, cfg.clone()))
        .expect("mqtt");
    spawner
        .spawn(mqtt_prov_task(cfg.node_id))
        .expect("mqtt_prov");

    if bridge_enabled {
        spawner
            .spawn(udp_bridge_task(stack, cfg.net_id, cfg.node_id, net_key, rng))
            .expect("bridge");
    }

    info!(
        "NowMesh net={} node={} online on ch {} (relay={}, bridge={})",
        cfg.net_id, cfg.node_id, cfg.wifi_channel, cfg.can_relay, bridge_enabled
    );
}

#[embassy_executor::task]
async fn portal_guard_task(
    boot_btn: Input<'static>,
    mut flash: FlashStorage<'static>,
    mut relay_journal: RelayStateJournal,
    mut clear_cycle_pending: bool,
    mut cfg: NodeConfig,
    rng: Rng,
) {
    const RELAY_STATE_SAVE_DEBOUNCE: Duration = Duration::from_secs(3);
    let booted_at = Instant::now();
    let mut boot_trigger = SwitchTrigger::new(true, true, boot_btn.is_high());
    let mut press_at: Option<Instant> = None;
    let mut state_dirty_since: Option<Instant> = None;
    let mut pending_relay_mask = relay_journal.last_mask();
    let init_delay = 1500 + (((cfg.node_id as u64) * 40) % 400);
    let mut prov = crate::prov::ProvResponder::new(init_delay);

    loop {
        prov.tick(&mut cfg, Some(&mut flash), rng.random() as u64, true).await;
        let restore_mask = cfg.restore_last_mask();
        if restore_mask != 0 {
            let desired = crate::ha_mqtt::relay_state_mask() & restore_mask;
            if desired != relay_journal.last_mask() {
                match state_dirty_since {
                    Some(since) if desired == pending_relay_mask => {
                        if since.elapsed() >= RELAY_STATE_SAVE_DEBOUNCE {
                            match relay_journal.save(&mut flash, desired) {
                                Ok(true) => {
                                    info!("Saved relay state mask=0x{:02x}", desired);
                                    state_dirty_since = None;
                                }
                                Ok(false) => state_dirty_since = None,
                                Err(()) => {
                                    log::warn!("Failed saving relay state mask=0x{:02x}", desired);
                                    state_dirty_since = Some(Instant::now());
                                }
                            }
                        }
                    }
                    _ => {
                        pending_relay_mask = desired;
                        state_dirty_since = Some(Instant::now());
                    }
                }
            } else {
                state_dirty_since = None;
            }
        }
        if clear_cycle_pending && booted_at.elapsed() >= POWER_CYCLE_CLEAR_DELAY {
            PortalState::EMPTY.save(&mut flash);
            clear_cycle_pending = false;
            info!("Power-cycle boot counter cleared");
        }

        if boot_btn.is_low() {
            if press_at.is_none() {
                press_at = Some(Instant::now());
            }
        } else if let Some(started) = press_at.take() {
            let held = started.elapsed();
            if held >= Duration::from_millis(50) && held < Duration::from_millis(1500) {
                info!("BOOT short press ({}ms) -> opening 60s Join Window", held.as_millis());
                let _ = JOIN_WINDOW_CH.try_send(());
            } else {
                info!("BOOT press ignored ({}ms)", held.as_millis());
            }
        }

        let btn_triggered = boot_trigger.update(boot_btn.is_high());
        let remote_triggered = PORTAL_REQ_CH.try_receive().is_ok();

        if btn_triggered || remote_triggered {
            if btn_triggered {
                info!("BOOT (GPIO9) held 5s -> scheduling Captive Portal reboot");
            } else {
                info!("Portal requested by switch/command -> scheduling Captive Portal reboot");
            }

            if restore_mask != 0 {
                let desired = crate::ha_mqtt::relay_state_mask() & restore_mask;
                let _ = relay_journal.save(&mut flash, desired);
            }
            PortalState {
                force_portal: true,
                boot_cycle_count: 0,
            }
            .save(&mut flash);

            // Wait until GPIO9 is released so RTC_SW_SYS_RST does not latch ROM DOWNLOAD mode (boot:0x5)
            if boot_btn.is_low() {
                info!("Release BOOT (GPIO9) to reboot into Captive Portal");
                while boot_btn.is_low() {
                    Timer::after(Duration::from_millis(20)).await;
                }
                Timer::after(Duration::from_millis(100)).await;
            }

            esp_hal::system::software_reset();
        }

        Timer::after(Duration::from_millis(20)).await;
    }
}

#[embassy_executor::task]
async fn mesh_rx_task(
    mut receiver: EspNowReceiver<'static>,
    net_key: [u8; 16],
    my_node_id: u8,
    rng: Rng,
    bridge_enabled: bool,
) {
    let mut last_conflict_log: Option<Instant> = None;

    loop {
        let packet = receiver.receive_async().await;
        let data = packet.data();
        if let Some(pair_msg) = PairMsg::decode(data) {
            let _ = PAIR_RX_CH.try_send(pair_msg);
            continue;
        }
        let Some(frame) = MeshFrame::decode(data, &net_key) else {
            continue;
        };

        let (action, conflict) = {
            let mut guard = ROUTER.lock().await;
            match guard.as_mut() {
                Some(router) => (
                    router.process_incoming(frame),
                    router.detect_id_conflict(&frame),
                ),
                None => (RouteAction::Drop, None),
            }
        };
        if let Some((local_epoch, local_tx_seq)) = conflict {
            if last_conflict_log
                .map(|t| t.elapsed() >= Duration::from_secs(5))
                .unwrap_or(true)
            {
                last_conflict_log = Some(Instant::now());
                log::warn!(
                    "NODE ID CONFLICT: rx origin_id={} epoch={} seq={} (local epoch={} tx_seq={})",
                    frame.origin_id,
                    frame.epoch,
                    frame.seq_num,
                    local_epoch,
                    local_tx_seq
                );
            }
        }

        if !matches!(action, RouteAction::Drop)
            && frame.origin_id != my_node_id
            && frame.origin_id != 0
            && frame.origin_id != 255
        {
            crate::prov::touch_peer(frame.origin_id);
        }

        if !matches!(action, RouteAction::Drop) && bridge_enabled && !frame.payload.is_provisioning() {
            let _ = BRIDGE_TX_CH.try_send(frame);
        }

        if matches!(action, RouteAction::LocalOnly | RouteAction::LocalAndForward(_)) {
            match frame.payload {
                Payload::NodeInfo {
                    flags,
                    relay_mask,
                    cfg_rev,
                    name_len,
                    name,
                } => {
                    let len = (name_len as usize).min(name.len());
                    crate::prov::update_peer_info(
                        frame.origin_id,
                        flags,
                        relay_mask,
                        cfg_rev,
                        &name[..len],
                    );
                }
                Payload::CfgData { .. } | Payload::CfgAck { .. } => {
                    let _ = crate::prov::PROV_REPLY_CH.try_send(frame);
                }
                p if p.is_provisioning() => {
                    let _ = crate::prov::PROV_RX_CH.try_send(frame);
                }
                Payload::IdProbe => {
                    if frame.dst_node == my_node_id {
                        let reply = {
                            let mut guard = ROUTER.lock().await;
                            guard
                                .as_mut()
                                .map(|r| r.build_frame(0, frame.src_node, 0, Payload::IdBusy))
                        };
                        if let Some(rf) = reply {
                            let _ = MESH_TX_CH.try_send(rf);
                        }
                    }
                }
                Payload::IdBusy => {
                    let _ = ID_BUSY_CH.try_send(frame.src_node);
                }
                Payload::PermitJoin(secs) => {
                    if frame.src_node != my_node_id && secs > 0 {
                        info!(
                            "Remote PermitJoin({}s) from node {} -> opening Join Window",
                            secs, frame.src_node
                        );
                        let _ = JOIN_WINDOW_CH.try_send(());
                    }
                }
                _ => {
                    let _ = LOCAL_RX_CH.try_send(frame);
                }
            }
        }

        if let RouteAction::ForwardOnly(fwd) | RouteAction::LocalAndForward(fwd) = action {
            let jitter_ms = (rng.random() % 14) + 2; // 2..=15 ms anti-storm relay jitter
            Timer::after(Duration::from_millis(jitter_ms as u64)).await;
            let _ = MESH_TX_CH.try_send(fwd);
        }
    }
}

#[embassy_executor::task]
async fn mesh_tx_task(mut sender: EspNowSender<'static>, net_key: [u8; 16]) {
    let mut buf = [0u8; MAX_FRAME_LEN];
    let mut last_tx_err_log: Option<Instant> = None;

    loop {
        match select(MESH_TX_CH.receive(), PAIR_TX_CH.receive()).await {
            Either::First(frame) => {
                let len = frame.encode(&net_key, &mut buf);
                for burst in 0..3 {
                    if let Err(e) = sender.send_async(&BROADCAST_ADDRESS, &buf[..len]).await {
                        if last_tx_err_log
                            .map(|t| t.elapsed() >= Duration::from_secs(5))
                            .unwrap_or(true)
                        {
                            last_tx_err_log = Some(Instant::now());
                            log::warn!("ESP-NOW mesh TX err (len={}): {:?}", len, e);
                        }
                    }
                    if burst < 2 {
                        Timer::after(Duration::from_millis(2)).await;
                    }
                }
            }
            Either::Second(pair_pkt) => {
                for burst in 0..3 {
                    if let Err(e) = sender
                        .send_async(&BROADCAST_ADDRESS, pair_pkt.as_bytes())
                        .await
                    {
                        log::warn!("ESP-NOW pair TX err (len={}): {:?}", pair_pkt.as_bytes().len(), e);
                    }
                    if burst < 2 {
                        Timer::after(Duration::from_millis(2)).await;
                    }
                }
            }
        }
    }
}

#[embassy_executor::task]
async fn udp_bridge_task(
    stack: embassy_net::Stack<'static>,
    local_net_id: u16,
    local_node_id: u8,
    net_key: [u8; 16],
    rng: Rng,
) {
    stack.wait_config_up().await;

    let mut rx_meta = [PacketMetadata::EMPTY; 4];
    let mut rx_buf = [0u8; 512];
    let mut tx_meta = [PacketMetadata::EMPTY; 4];
    let mut tx_buf = [0u8; 512];

    let Ok(mut bridge) = UdpBridge::new(
        stack,
        local_net_id,
        local_node_id,
        &mut rx_meta,
        &mut rx_buf,
        &mut tx_meta,
        &mut tx_buf,
    ) else {
        return;
    };

    bridge
        .send_beacon(rng.random(), |data| MeshFrame::sign_bytes(data, &net_key))
        .await;

    let mut raw_frame = [0u8; MAX_FRAME_LEN];
    let mut last_beacon = Instant::now();

    loop {
        if last_beacon.elapsed() >= Duration::from_secs(30) {
            bridge
                .send_beacon(rng.random(), |data| MeshFrame::sign_bytes(data, &net_key))
                .await;
            last_beacon = Instant::now();
        }

        match select(
            BRIDGE_TX_CH.receive(),
            bridge.recv_from_peers(&mut raw_frame, |data, tag| {
                MeshFrame::sign_bytes(data, &net_key) == tag
            }),
        )
        .await
        {
            Either::First(frame) => {
                let mut encoded = [0u8; MAX_FRAME_LEN];
                let len = frame.encode(&net_key, &mut encoded);
                bridge.forward_to_peers(&encoded[..len]).await;
            }
            Either::Second(Some(len)) => {
                if let Some(frame) = MeshFrame::decode(&raw_frame[..len], &net_key) {
                    let action = {
                        let mut guard = ROUTER.lock().await;
                        match guard.as_mut() {
                            Some(router) => router.ingest_bridged(frame),
                            None => RouteAction::Drop,
                        }
                    };
                    match action {
                        RouteAction::Drop => {}
                        RouteAction::LocalOnly => {
                            let _ = LOCAL_RX_CH.try_send(frame);
                        }
                        RouteAction::ForwardOnly(fwd) => {
                            let _ = MESH_TX_CH.try_send(fwd);
                        }
                        RouteAction::LocalAndForward(fwd) => {
                            let _ = LOCAL_RX_CH.try_send(frame);
                            let _ = MESH_TX_CH.try_send(fwd);
                        }
                    }
                }
            }
            Either::Second(None) => {}
        }
    }
}

#[embassy_executor::task]
async fn board_io_task(mut engine: EndpointEngine<'static>, node_id: u8, rng: Rng) {
    let mut out_cmds: Vec<OutboundCommand, 16> = Vec::new();

    // Post-outage boot stagger: (node_id * 5 ms) + random(0..15 ms)
    let stagger_ms = (node_id as u64) * 5 + ((rng.random() % 16) as u64);
    Timer::after(Duration::from_millis(stagger_ms)).await;

    engine.queue_boot_queries(&mut out_cmds);
    flush_outbound(&mut out_cmds).await;

    loop {
        let now = Instant::now();

        while let Ok(frame) = LOCAL_RX_CH.try_receive() {
            match frame.payload {
                Payload::IdProbe | Payload::IdBusy => continue,
                Payload::PermitJoin(secs) => {
                    if frame.src_node == node_id && frame.seq_num == 0 && secs > 0 {
                        let tx_frame = {
                            let mut guard = ROUTER.lock().await;
                            guard.as_mut().map(|r| {
                                r.build_frame(
                                    0,
                                    crate::protocol::BROADCAST_NODE,
                                    0xFF,
                                    Payload::PermitJoin(secs),
                                )
                            })
                        };
                        if let Some(tf) = tx_frame {
                            let _ = MESH_TX_CH.try_send(tf);
                        }
                    }
                    continue;
                }
                _ => {}
            }
            engine.handle_incoming(
                frame.src_node,
                frame.src_ep,
                frame.dst_ep,
                frame.payload,
                now,
                &mut out_cmds,
            );
        }

        engine.poll(now, &mut out_cmds);
        flush_outbound(&mut out_cmds).await;

        Timer::after(Duration::from_millis(5)).await;
    }
}

async fn flush_outbound(cmds: &mut Vec<OutboundCommand, 16>) {
    if cmds.is_empty() {
        return;
    }

    let mut guard = ROUTER.lock().await;
    let Some(router) = guard.as_mut() else {
        cmds.clear();
        return;
    };

    for cmd in cmds.iter() {
        match cmd.payload {
            Payload::StateReport { .. } => {
                let _ = MQTT_EVENT_CH.try_send(MqttEvent::State { ep: cmd.src_ep });
            }
            Payload::ButtonEvent(gesture) => {
                let _ = MQTT_EVENT_CH.try_send(MqttEvent::Button {
                    ep: cmd.src_ep,
                    gesture,
                });
            }
            Payload::PowerReport(reading) => {
                let _ = MQTT_EVENT_CH.try_send(MqttEvent::Power {
                    ep: cmd.src_ep,
                    reading,
                });
            }
            _ => {}
        }
        let frame = router.build_frame(cmd.src_ep, cmd.dst_node, cmd.dst_ep, cmd.payload);
        if cmd.dst_node == router.node_id() || cmd.dst_node == crate::protocol::BROADCAST_NODE {
            let _ = LOCAL_RX_CH.try_send(frame);
        }
        if cmd.dst_node != router.node_id() {
            let _ = MESH_TX_CH.try_send(frame);
        }
    }
    cmds.clear();
}

// NOWMESH_PORTAL_NET_TASK_START
#[embassy_executor::task]
async fn portal_net_task(
    mut runner: embassy_net::Runner<
        'static,
        crate::portal_net::PortalNetDriver<esp_radio::wifi::WifiDevice<'static>>,
    >,
) {
    runner.run().await
}
// NOWMESH_PORTAL_NET_TASK_END

async fn run_join_client(
    wifi_ctrl: &mut esp_radio::wifi::WifiController<'static>,
    esp_now: esp_radio::esp_now::EspNow<'static>,
    rng: &Rng,
) -> Option<JoinCredentials> {
    let (manager, mut sender, mut receiver) = esp_now.split();
    let nonce: [u8; 4] = random_bytes(rng);
    let joiner_priv: [u8; 32] = random_bytes(rng);
    let joiner_pub = x25519_public(&joiner_priv);
    let req_pkt = build_req(nonce, &joiner_pub);

    for ch in [6u8, 1, 11, 2, 3, 4, 5, 7, 8, 9, 10, 12, 13] {
        let _ = wifi_ctrl.stop();
        if wifi_ctrl
            .set_config(&ModeConfig::Client(ClientConfig::default().with_channel(ch)))
            .is_err()
            || wifi_ctrl.start().is_err()
        {
            continue;
        }
        set_tx_power_cap();

        let peer = PeerInfo {
            interface: EspNowWifiInterface::Sta,
            peer_address: BROADCAST_ADDRESS,
            lmk: None,
            channel: Some(ch),
            encrypt: false,
        };
        if let Err(e) = if manager.peer_exists(&BROADCAST_ADDRESS) {
            manager.modify_peer(peer)
        } else {
            manager.add_peer(peer)
        } {
            log::warn!("Join sweep: peer setup err on ch {}: {:?}", ch, e);
        }
        if let Err(e) = manager.set_channel(ch) {
            log::warn!("Join sweep: set_channel({}) err: {:?}", ch, e);
        }

        info!("Join sweep: probing ch {}", ch);
        let deadline = Instant::now() + JOIN_CLIENT_DWELL + Duration::from_millis(400);
        let mut next_tx = Instant::now();

        while Instant::now() < deadline {
            if Instant::now() >= next_tx {
                for burst in 0..3 {
                    if let Err(e) = sender.send_async(&BROADCAST_ADDRESS, req_pkt.as_bytes()).await {
                        log::warn!("JoinReq TX err on ch {}: {:?}", ch, e);
                    }
                    if burst < 2 {
                        Timer::after(Duration::from_millis(2)).await;
                    }
                }
                next_tx = Instant::now() + Duration::from_millis(500);
            }

            let rem = deadline.saturating_duration_since(Instant::now());
            if let Ok(packet) =
                with_timeout(rem.min(Duration::from_millis(120)), receiver.receive_async()).await
            {
                if let Some(PairMsg::JoinOffer {
                    nonce: offer_nonce,
                    sponsor_pub,
                    ciphertext,
                    tag,
                    raw,
                    ..
                }) = PairMsg::decode(packet.data())
                {
                    info!(
                        "JoinOffer rx on ch {} (nonce_match={})",
                        ch,
                        offer_nonce == nonce
                    );
                    let t_open = Instant::now();
                    if let Some((creds, mac_key)) = open_offer(
                        &joiner_priv,
                        &joiner_pub,
                        &nonce,
                        &offer_nonce,
                        &sponsor_pub,
                        &ciphertext,
                        &tag,
                        &raw,
                    ) {
                        info!(
                            "JoinOffer verified in {}ms -> node={} ch={}; sending JoinConfirm",
                            t_open.elapsed().as_millis(),
                            creds.node_id,
                            creds.wifi_channel
                        );
                        let confirm = build_confirm(nonce, creds.node_id, &mac_key);
                        for burst in 0..3 {
                            if let Err(e) = sender
                                .send_async(&BROADCAST_ADDRESS, confirm.as_bytes())
                                .await
                            {
                                log::warn!("JoinConfirm TX err: {:?}", e);
                            }
                            if burst < 2 {
                                Timer::after(Duration::from_millis(2)).await;
                            }
                        }
                        return Some(creds);
                    } else {
                        log::warn!("open_offer failed on ch {}", ch);
                    }
                }
            }
        }
    }
    None
}

struct PendingOffer {
    nonce: [u8; 4],
    assigned_id: u8,
    mac_key: [u8; 32],
    packet: PairPacket,
    expires_at: Instant,
}

#[embassy_executor::task]
async fn pairing_sponsor_task(wifi_channel: u8, net_key: [u8; 16], rng: Rng) {
    let mut last_joined_id: u8 = 0;

    loop {
        JOIN_WINDOW_CH.receive().await;
        PAIR_STOP_SIG.reset();
        let window_end = Instant::now() + JOIN_WINDOW_DURATION;
        while PAIR_RX_CH.try_receive().is_ok() {}
        set_led_mode(LED_JOIN_WINDOW);
        crate::portal::set_portal_pair_state(
            true,
            JOIN_WINDOW_DURATION.as_secs().min(255) as u8,
            last_joined_id,
        );
        info!("Join window OPEN for 60s on ch {}", wifi_channel);

        let mut pending: Option<PendingOffer> = None;

        loop {
            let rem = window_end.saturating_duration_since(Instant::now());
            if rem.as_ticks() == 0 {
                restore_led_base_mode();
                crate::portal::set_portal_pair_state(false, 0, last_joined_id);
                info!("Join window closed (timeout)");
                break;
            }
            let rem_sec = ((rem.as_millis() + 999) / 1000).min(255) as u8;
            crate::portal::set_portal_pair_state(true, rem_sec, last_joined_id);

            let wait_dur = rem.min(Duration::from_millis(500));
            let msg = match select(
                select(PAIR_RX_CH.receive(), PAIR_STOP_SIG.wait()),
                Timer::after(wait_dur),
            )
            .await
            {
                Either::First(Either::First(m)) => m,
                Either::First(Either::Second(())) => {
                    restore_led_base_mode();
                    crate::portal::set_portal_pair_state(false, 0, last_joined_id);
                    info!("Join window closed (stopped)");
                    break;
                }
                Either::Second(()) => continue,
            };

            match msg {
                PairMsg::JoinReq { nonce, joiner_pub } => {
                    // Re-send cached offer on duplicate JoinReq retry from the same joiner.
                    if let Some(p) = &pending {
                        if p.nonce == nonce && Instant::now() < p.expires_at {
                            let _ = PAIR_TX_CH.try_send(p.packet);
                            info!("Re-sent cached JoinOffer for node_id={}", p.assigned_id);
                            continue;
                        }
                    }
                    let t_req = Instant::now();

                    // Anti-collision jitter across multiple open sponsors.
                    let jitter_ms = (rng.random() % 100) + 20;
                    Timer::after(Duration::from_millis(jitter_ms as u64)).await;

                    let mut chosen: Option<u8> = None;
                    let (net_id, my_id) = {
                        let guard = ROUTER.lock().await;
                        match guard.as_ref() {
                            Some(r) => (r.net_id(), r.node_id()),
                            None => continue,
                        }
                    };

                    for _ in 0..5 {
                        let candidate = {
                            let guard = ROUTER.lock().await;
                            guard.as_ref().and_then(|r| r.suggest_free_node_id())
                        };
                        let Some(id) = candidate else { break };

                        while ID_BUSY_CH.try_receive().is_ok() {}
                        let mut busy = false;
                        for round in 0..3u8 {
                            let probe_frame = {
                                let mut guard = ROUTER.lock().await;
                                guard
                                    .as_mut()
                                    .map(|r| r.build_frame(0, id, 0, Payload::IdProbe))
                            };
                            if let Some(pf) = probe_frame {
                                let _ = MESH_TX_CH.try_send(pf);
                            }

                            let probe_end = Instant::now() + JOIN_PROBE_WAIT;
                            while Instant::now() < probe_end {
                                let wait = probe_end.saturating_duration_since(Instant::now());
                                match with_timeout(wait, ID_BUSY_CH.receive()).await {
                                    Ok(busy_id) if busy_id == id => {
                                        busy = true;
                                        break;
                                    }
                                    Ok(_) => {}
                                    Err(_) => break,
                                }
                            }
                            if busy {
                                info!(
                                    "Join probe: node_id={} busy (round {}/3), trying another ID",
                                    id,
                                    round + 1
                                );
                                break;
                            }
                            if round < 2 {
                                Timer::after(Duration::from_millis(20)).await;
                            }
                        }

                        if busy {
                            let mut guard = ROUTER.lock().await;
                            if let Some(r) = guard.as_mut() {
                                r.mark_node_seen(id);
                            }
                        } else {
                            chosen = Some(id);
                            break;
                        }
                    }

                    let Some(assigned_id) = chosen else {
                        log::warn!("No free node ID available for join request");
                        continue;
                    };

                    let sponsor_priv: [u8; 32] = random_bytes(&rng);
                    let creds = JoinCredentials {
                        net_id,
                        node_id: assigned_id,
                        wifi_channel,
                        net_key,
                    };
                    let t_build = Instant::now();
                    if let Some((packet, mac_key)) =
                        build_offer(nonce, &joiner_pub, &sponsor_priv, my_id, &creds)
                    {
                        let build_ms = t_build.elapsed().as_millis();
                        pending = Some(PendingOffer {
                            nonce,
                            assigned_id,
                            mac_key,
                            packet,
                            expires_at: Instant::now() + Duration::from_secs(5),
                        });
                        if PAIR_TX_CH.try_send(packet).is_err() {
                            log::warn!("PAIR_TX_CH full; dropped JoinOffer");
                        }
                        info!(
                            "Sent JoinOffer proposing node_id={} (build={}ms total={}ms)",
                            assigned_id,
                            build_ms,
                            t_req.elapsed().as_millis()
                        );
                    }
                }
                PairMsg::JoinConfirm {
                    nonce,
                    accepted_node_id,
                    tag,
                    raw,
                } => {
                    if let Some(p) = &pending {
                        if p.nonce == nonce
                            && p.assigned_id == accepted_node_id
                            && Instant::now() < p.expires_at
                            && verify_confirm(&raw, &tag, &p.mac_key)
                        {
                            let mut guard = ROUTER.lock().await;
                            if let Some(r) = guard.as_mut() {
                                r.mark_node_seen(accepted_node_id);
                                crate::prov::touch_peer(accepted_node_id);
                            }
                            last_joined_id = accepted_node_id;
                            let rem_after = window_end.saturating_duration_since(Instant::now());
                            let rem_sec = ((rem_after.as_millis() + 999) / 1000).min(255) as u8;
                            crate::portal::set_portal_pair_state(true, rem_sec, last_joined_id);
                            info!(
                                "Join COMPLETE: node {} added to mesh (window stays open)",
                                accepted_node_id
                            );
                            pending = None;
                            set_led_mode(LED_PAIRED);
                            Timer::after(Duration::from_millis(700)).await;
                            if Instant::now() < window_end {
                                set_led_mode(LED_JOIN_WINDOW);
                            }
                        }
                    }
                }
                PairMsg::JoinOffer { .. } => {}
            }
        }
    }
}

// --- Batch 1: GPIO8 Status LED (ESP32-C3 SuperMini blue LED is active-LOW) ---
const LED_OFF: u8 = 0;
const LED_JOIN_WINDOW: u8 = 1;
const LED_SWEEPING: u8 = 2;
const LED_PAIRED: u8 = 3;
const LED_PORTAL: u8 = 4;
const LED_IDENTIFY: u8 = 5;

static LED_STATE: BlockingMutex<CriticalSectionRawMutex, Cell<(u8, u8, u8)>> =
    BlockingMutex::new(Cell::new((LED_OFF, LED_OFF, LED_OFF)));
static LED_IDENTIFY_UNTIL_MS: BlockingMutex<CriticalSectionRawMutex, Cell<u64>> =
    BlockingMutex::new(Cell::new(0));
static LED_CHANGED: Signal<CriticalSectionRawMutex, ()> = Signal::new();

fn read_led_state() -> (u8, u8) {
    LED_STATE.lock(|c| {
        let (m, b, _) = c.get();
        (m, b)
    })
}

fn set_led_mode(mode: u8) {
    LED_STATE.lock(|c| {
        let (_, base, _) = c.get();
        c.set((mode, base, mode));
    });
    LED_CHANGED.signal(());
}

fn set_led_base_mode(base: u8) {
    LED_STATE.lock(|c| c.set((base, base, base)));
    LED_CHANGED.signal(());
}

fn restore_led_base_mode() {
    LED_STATE.lock(|c| {
        let (_, base, _) = c.get();
        c.set((base, base, base));
    });
    LED_CHANGED.signal(());
}

pub fn trigger_led_identify(secs: u8) {
    let dur_ms = (secs.clamp(1, 30) as u64) * 1000;
    LED_IDENTIFY_UNTIL_MS.lock(|c| c.set(Instant::now().as_millis().saturating_add(dur_ms)));
    LED_STATE.lock(|c| {
        let (cur, base, prev) = c.get();
        let resume = if cur == LED_IDENTIFY { prev } else { cur };
        c.set((LED_IDENTIFY, base, resume));
    });
    LED_CHANGED.signal(());
}

fn finish_led_identify() {
    LED_STATE.lock(|c| {
        let (cur, base, prev) = c.get();
        if cur == LED_IDENTIFY {
            c.set((prev, base, base));
        }
    });
}

async fn led_wait_ms(ms: u64) -> bool {
    matches!(
        select(Timer::after(Duration::from_millis(ms)), LED_CHANGED.wait()).await,
        Either::Second(_)
    )
}

#[embassy_executor::task]
async fn status_led_task(mut led: Output<'static>) {
    loop {
        let (mode, base) = read_led_state();
        match mode {
            LED_JOIN_WINDOW => {
                led.set_low();
                if led_wait_ms(500).await {
                    continue;
                }
                led.set_high();
                let _ = led_wait_ms(500).await;
            }
            LED_SWEEPING => {
                led.set_low();
                if led_wait_ms(100).await {
                    continue;
                }
                led.set_high();
                if led_wait_ms(100).await {
                    continue;
                }
                led.set_low();
                if led_wait_ms(100).await {
                    continue;
                }
                led.set_high();
                let _ = led_wait_ms(700).await;
            }
            LED_PAIRED => {
                let mut interrupted = false;
                for _ in 0..5 {
                    led.set_low();
                    if led_wait_ms(60).await {
                        interrupted = true;
                        break;
                    }
                    led.set_high();
                    if led_wait_ms(60).await {
                        interrupted = true;
                        break;
                    }
                }
                if !interrupted && read_led_state().0 == LED_PAIRED {
                    LED_STATE.lock(|c| c.set((base, base, base)));
                }
            }
            LED_IDENTIFY => {
                if Instant::now().as_millis() >= LED_IDENTIFY_UNTIL_MS.lock(|c| c.get()) {
                    finish_led_identify();
                    continue;
                }
                let mut interrupted = false;
                for &(low, ms) in &[
                    (true, 55u64),
                    (false, 55),
                    (true, 55),
                    (false, 55),
                    (true, 55),
                    (false, 225),
                ] {
                    if low {
                        led.set_low();
                    } else {
                        led.set_high();
                    }
                    if led_wait_ms(ms).await {
                        interrupted = true;
                        break;
                    }
                }
                if !interrupted
                    && Instant::now().as_millis() >= LED_IDENTIFY_UNTIL_MS.lock(|c| c.get())
                {
                    finish_led_identify();
                }
            }
            LED_PORTAL => {
                led.set_low();
                LED_CHANGED.wait().await;
            }
            _ => {
                led.set_high();
                LED_CHANGED.wait().await;
            }
        }
    }
}

pub async fn send_prov_frame(dst_node: u8, payload: Payload) -> bool {
    let frame = {
        let mut guard = ROUTER.lock().await;
        guard
            .as_mut()
            .map(|r| r.build_frame(0, dst_node, 0, payload))
    };
    let Some(frame) = frame else {
        return false;
    };
    with_timeout(Duration::from_millis(250), MESH_TX_CH.send(frame))
        .await
        .is_ok()
}

#[embassy_executor::task]
async fn portal_prov_responder_task(mut cfg: NodeConfig, rng: Rng) {
    let mut prov = crate::prov::ProvResponder::new(800);
    loop {
        prov.tick(&mut cfg, None, rng.random() as u64, false).await;
        Timer::after(Duration::from_millis(20)).await;
    }
}

#[embassy_executor::task]
async fn portal_pair_bridge_task(provisioned: bool) {
    loop {
        let cmd = crate::portal::PORTAL_PAIR_CMD_CH.receive().await;
        if !provisioned {
            log::warn!("Ignoring portal pair command on unprovisioned node");
            crate::portal::set_portal_pair_state(false, 0, 0);
            continue;
        }
        if cmd == 1 {
            if !crate::portal::get_portal_pair_state().0 {
                let _ = JOIN_WINDOW_CH.try_send(());
            }
        } else {
            while JOIN_WINDOW_CH.try_receive().is_ok() {}
            PAIR_STOP_SIG.signal(());
        }
    }
}
