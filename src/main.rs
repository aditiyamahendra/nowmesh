#![no_std]
#![no_main]

extern crate alloc;

mod bridge;
mod config;
mod endpoints;
mod ha_mqtt;
mod mesh;
mod portal;
mod portal_net;
mod portal_trigger;
mod protocol;
mod pzem;

use core::fmt::Write as _;
use core::net::Ipv4Addr;

use embassy_executor::Spawner;
use embassy_futures::select::{select, Either};
use embassy_net::{udp::PacketMetadata, Ipv4Cidr, StaticConfigV4};
use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_sync::channel::Channel;
use embassy_sync::mutex::Mutex;
use embassy_time::{Duration, Instant, Timer};
use embedded_storage::{ReadStorage, Storage};
use esp_backtrace as _;
use esp_bootloader_esp_idf::esp_app_desc;
use esp_hal::clock::CpuClock;
use esp_hal::gpio::{AnyPin, Input, InputConfig, Pull};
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
use crate::ha_mqtt::{ha_mqtt_task, net_task, MqttEvent, MQTT_EVENT_CH};
use crate::mesh::{MeshRouter, RouteAction};
use crate::portal::run_portal;
use crate::portal_trigger::{SwitchTrigger, POWER_CYCLE_CLEAR_DELAY, POWER_CYCLE_TARGET};
use crate::protocol::{MeshFrame, Payload, MAX_FRAME_LEN};

esp_app_desc!();

pub static LOCAL_RX_CH: Channel<CriticalSectionRawMutex, MeshFrame, 16> = Channel::new();
/// Send `()` from any endpoint (5x rocker toggle / 5s momentary hold) or MQTT handler
/// to set `force_portal` and reboot cleanly into the Captive Portal.
pub static PORTAL_REQ_CH: Channel<CriticalSectionRawMutex, (), 1> = Channel::new();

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

    if enter_portal || power_cycle_triggered {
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

        let ap_cfg = AccessPointConfig::default()
            .with_ssid(alloc::string::String::from(ssid.as_str()));
        wifi_ctrl
            .set_config(&ModeConfig::ApSta(ClientConfig::default(), ap_cfg))
            .expect("Failed to configure Wi-Fi SoftAP+STA");
        wifi_ctrl.start().expect("Failed to start Wi-Fi SoftAP+STA");
        // NOWMESH_TX_POWER_CAP_START
        {
            unsafe extern "C" {
                fn esp_wifi_set_max_tx_power(power: i8) -> i32;
            }
            let _tx_ret = unsafe { esp_wifi_set_max_tx_power(60) }; // 15 dBm (60 * 0.25 dBm)
            log::info!("Wi-Fi max TX power set to 15 dBm (raw=60), ret={}", _tx_ret);
        }
        // NOWMESH_TX_POWER_CAP_END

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
    // NOWMESH_TX_POWER_CAP_START
    {
        unsafe extern "C" {
            fn esp_wifi_set_max_tx_power(power: i8) -> i32;
        }
        let _tx_ret = unsafe { esp_wifi_set_max_tx_power(60) }; // 15 dBm (60 * 0.25 dBm)
        log::info!("Wi-Fi max TX power set to 15 dBm (raw=60), ret={}", _tx_ret);
    }
    // NOWMESH_TX_POWER_CAP_END

    let esp_now = interfaces.esp_now;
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

    let mut engine = build_endpoints(&cfg, pins, Some(peripherals.UART1));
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

    spawner
        .spawn(portal_guard_task(boot_btn, flash, clear_cycle_pending))
        .expect("portal_guard");
    spawner
        .spawn(mesh_rx_task(receiver, net_key, rng, bridge_enabled))
        .expect("rx");
    spawner.spawn(mesh_tx_task(sender, net_key)).expect("tx");
    spawner
        .spawn(board_io_task(engine, cfg.node_id, rng))
        .expect("io");
    spawner.spawn(net_task(runner)).expect("net");
    spawner
        .spawn(ha_mqtt_task(wifi_ctrl, stack, cfg.clone()))
        .expect("mqtt");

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
    mut clear_cycle_pending: bool,
) {
    let booted_at = Instant::now();
    let mut boot_trigger = SwitchTrigger::new(true, true, boot_btn.is_high());

    loop {
        if clear_cycle_pending && booted_at.elapsed() >= POWER_CYCLE_CLEAR_DELAY {
            PortalState::EMPTY.save(&mut flash);
            clear_cycle_pending = false;
            info!("Power-cycle boot counter cleared");
        }

        let btn_triggered = boot_trigger.update(boot_btn.is_high());
        let remote_triggered = PORTAL_REQ_CH.try_receive().is_ok();

        if btn_triggered || remote_triggered {
            if btn_triggered {
                info!("BOOT (GPIO9) held 5s -> scheduling Captive Portal reboot");
            } else {
                info!("Portal requested by switch/command -> scheduling Captive Portal reboot");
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
    rng: Rng,
    bridge_enabled: bool,
) {
    loop {
        let packet = receiver.receive_async().await;
        let Some(frame) = MeshFrame::decode(packet.data(), &net_key) else {
            continue;
        };

        let action = {
            let mut guard = ROUTER.lock().await;
            match guard.as_mut() {
                Some(router) => router.process_incoming(frame),
                None => RouteAction::Drop,
            }
        };

        if !matches!(action, RouteAction::Drop) && bridge_enabled {
            let _ = BRIDGE_TX_CH.try_send(frame);
        }

        match action {
            RouteAction::Drop => {}
            RouteAction::LocalOnly => {
                let _ = LOCAL_RX_CH.try_send(frame);
            }
            RouteAction::ForwardOnly(fwd) => {
                let jitter_ms = (rng.random() % 14) + 2; // 2..=15 ms anti-storm relay jitter
                Timer::after(Duration::from_millis(jitter_ms as u64)).await;
                let _ = MESH_TX_CH.try_send(fwd);
            }
            RouteAction::LocalAndForward(fwd) => {
                let _ = LOCAL_RX_CH.try_send(frame);
                let jitter_ms = (rng.random() % 14) + 2;
                Timer::after(Duration::from_millis(jitter_ms as u64)).await;
                let _ = MESH_TX_CH.try_send(fwd);
            }
        }
    }
}

#[embassy_executor::task]
async fn mesh_tx_task(mut sender: EspNowSender<'static>, net_key: [u8; 16]) {
    let mut buf = [0u8; MAX_FRAME_LEN];

    loop {
        let frame = MESH_TX_CH.receive().await;
        let len = frame.encode(&net_key, &mut buf);

        for burst in 0..3 {
            let _ = sender.send_async(&BROADCAST_ADDRESS, &buf[..len]).await;
            if burst < 2 {
                Timer::after(Duration::from_millis(2)).await;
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
            Payload::StateReport { on, .. } => {
                let _ = MQTT_EVENT_CH.try_send(MqttEvent::State {
                    ep: cmd.src_ep,
                    on,
                });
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