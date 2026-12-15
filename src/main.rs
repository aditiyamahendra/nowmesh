#![no_std]
#![no_main]

extern crate alloc;

mod config;
mod endpoints;
mod ha_mqtt;
mod mesh;
mod protocol;

use embassy_executor::Spawner;
use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_sync::channel::Channel;
use embassy_sync::mutex::Mutex;
use embassy_time::{Duration, Instant, Timer};
use embedded_storage::ReadStorage;
use esp_backtrace as _;
use esp_bootloader_esp_idf::esp_app_desc;
use esp_hal::clock::CpuClock;
use esp_hal::gpio::AnyPin;
use esp_hal::peripherals::FLASH;
use esp_hal::rng::Rng;
use esp_hal::timer::timg::TimerGroup;
use esp_radio::esp_now::{
    EspNowReceiver, EspNowSender, EspNowWifiInterface, PeerInfo, BROADCAST_ADDRESS,
};
use esp_radio::wifi::{ClientConfig, ModeConfig};
use esp_storage::FlashStorage;
use heapless::Vec;
use log::info;

use crate::config::{NodeConfig, CONFIG_PARTITION_OFFSET};
use crate::endpoints::{build_endpoints, EndpointEngine, OutboundCommand};
use crate::mesh::{MeshRouter, RouteAction};
use crate::ha_mqtt::{ha_mqtt_task, net_task, MqttEvent, MQTT_EVENT_CH};
use crate::protocol::{MeshFrame, Payload, MAX_FRAME_LEN};

esp_app_desc!();

pub static LOCAL_RX_CH: Channel<CriticalSectionRawMutex, MeshFrame, 16> = Channel::new();
static MESH_TX_CH: Channel<CriticalSectionRawMutex, MeshFrame, 16> = Channel::new();
static ROUTER: Mutex<CriticalSectionRawMutex, Option<MeshRouter>> = Mutex::new(None);

fn load_and_bump_epoch(flash_periph: FLASH<'static>) -> NodeConfig {
    let mut flash = FlashStorage::new(flash_periph);
    let mut buf = [0u8; 512];
    if flash.read(CONFIG_PARTITION_OFFSET, &mut buf).is_ok() {
        if let Some(mut cfg) = NodeConfig::deserialize_from_flash_buf(&buf) {
            if cfg.is_provisioned() {
                cfg.boot_epoch = cfg.boot_epoch.wrapping_add(1).max(1);
                let _ = cfg.save_to_flash(&mut flash);
                return cfg;
            }
        }
    }
    NodeConfig::default_wall_controller_3g(1)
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

    let cfg = load_and_bump_epoch(peripherals.FLASH);
    let net_key = cfg.net_key;

    {
        let mut guard = ROUTER.lock().await;
        *guard = Some(MeshRouter::new(cfg.node_id, cfg.net_id, cfg.boot_epoch));
    }

    let radio_ctrl = alloc::boxed::Box::leak(alloc::boxed::Box::new(
        esp_radio::init().expect("Failed to initialize esp-radio"),
    ));
    let (mut wifi_ctrl, interfaces) =
        esp_radio::wifi::new(radio_ctrl, peripherals.WIFI, Default::default())
            .expect("Failed to create Wi-Fi controller");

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

    let esp_now = interfaces.esp_now;
    let (manager, sender, receiver) = esp_now.split();
    manager
        .add_peer(PeerInfo {
            interface: EspNowWifiInterface::Sta,
            peer_address: BROADCAST_ADDRESS,
            lmk: None,
            channel: Some(cfg.wifi_channel),
            encrypt: false,
        })
        .expect("Failed to register ESP-NOW broadcast peer");

    // Safe ESP32-C3 GPIOs (skipping strapping/flash pins)
    let pins: [Option<AnyPin<'static>>; 11] = [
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
    ];

    let engine = build_endpoints(&cfg, pins);
    let rng = Rng::new();
    let seed = ((rng.random() as u64) << 32) | (rng.random() as u64);
    let res = alloc::boxed::Box::leak(alloc::boxed::Box::new(embassy_net::StackResources::<4>::new()));
    let (stack, runner) = embassy_net::new(interfaces.sta, embassy_net::Config::dhcpv4(Default::default()), res, seed);
    spawner.spawn(mesh_rx_task(receiver, net_key, rng)).expect("rx");
    spawner.spawn(mesh_tx_task(sender, net_key)).expect("tx");
    spawner.spawn(board_io_task(engine)).expect("io");
    spawner.spawn(net_task(runner)).expect("net");
    spawner.spawn(ha_mqtt_task(wifi_ctrl, stack, cfg.clone())).expect("mqtt");
    info!("NowMesh node {} online on channel {}", cfg.node_id, cfg.wifi_channel);
}

#[embassy_executor::task]
async fn mesh_rx_task(mut receiver: EspNowReceiver<'static>, net_key: [u8; 16], rng: Rng) {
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

        match action {
            RouteAction::Drop => {}
            RouteAction::LocalOnly => {
                let _ = LOCAL_RX_CH.try_send(frame);
            }
            RouteAction::ForwardOnly(fwd) => {
                let jitter_ms = (rng.random() % 4) + 1;
                Timer::after(Duration::from_millis(jitter_ms as u64)).await;
                let _ = MESH_TX_CH.try_send(fwd);
            }
            RouteAction::LocalAndForward(fwd) => {
                let _ = LOCAL_RX_CH.try_send(frame);
                let jitter_ms = (rng.random() % 4) + 1;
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
                Timer::after(Duration::from_millis(6)).await;
            }
        }
    }
}

#[embassy_executor::task]
async fn board_io_task(mut engine: EndpointEngine<'static>) {
    let mut out_cmds: Vec<OutboundCommand, 16> = Vec::new();

    Timer::after(Duration::from_millis(120)).await;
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
            Payload::StateReport { on, .. } => { let _ = MQTT_EVENT_CH.try_send(MqttEvent::State { ep: cmd.src_ep, on }); }
            Payload::ButtonEvent(gesture) => { let _ = MQTT_EVENT_CH.try_send(MqttEvent::Button { ep: cmd.src_ep, gesture }); }
            _ => {}
        }
        let frame = router.build_frame(cmd.src_ep, cmd.dst_node, cmd.dst_ep, cmd.payload);
        let _ = MESH_TX_CH.try_send(frame);
    }
    cmds.clear();
}