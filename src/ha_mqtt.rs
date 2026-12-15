use core::fmt::Write;
use core::net::Ipv4Addr;
use embassy_futures::select::{select, Either};
use embassy_net::dns::DnsQueryType;
use embassy_net::tcp::TcpSocket;
use embassy_net::{IpAddress, IpEndpoint, Runner, Stack};
use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_sync::channel::Channel;
use embassy_time::{Duration, Timer};
use embedded_io_async::Write as AsyncWrite;
use esp_radio::wifi::{WifiController, WifiDevice, WifiEvent};
use log::{info, warn};

use crate::config::{EndpointProfile, NodeConfig, RestoreMode, MAX_ENDPOINTS};
use crate::protocol::{Gesture, MeshFrame, Payload, DEFAULT_TTL};

#[derive(Clone, Copy, Debug)]
pub enum MqttEvent {
    State { ep: u8, on: bool },
    Button { ep: u8, gesture: Gesture },
}

pub static MQTT_EVENT_CH: Channel<CriticalSectionRawMutex, MqttEvent, 16> = Channel::new();

#[embassy_executor::task]
pub async fn net_task(mut runner: Runner<'static, WifiDevice<'static>>) {
    runner.run().await;
}

#[embassy_executor::task]
pub async fn ha_mqtt_task(mut wifi_ctrl: WifiController<'static>, stack: Stack<'static>, cfg: NodeConfig) {
    if cfg.wifi_ssid.is_empty() {
        info!("Wi-Fi SSID empty; running in offline-only ESP-NOW mesh mode");
        core::future::pending::<()>().await;
    }
    loop {
        if !matches!(wifi_ctrl.is_connected(), Ok(true)) {
            if let Err(e) = wifi_ctrl.connect_async().await {
                warn!("Wi-Fi connect failed: {:?}; retrying in 5s", e);
                Timer::after(Duration::from_secs(5)).await;
                continue;
            }
        }
        stack.wait_config_up().await;
        if cfg.mqtt_host.is_empty() {
            wifi_ctrl.wait_for_event(WifiEvent::StaDisconnected).await;
            continue;
        }
        match select(mqtt_session(stack, &cfg), wifi_ctrl.wait_for_event(WifiEvent::StaDisconnected)).await {
            Either::First(res) => {
                warn!("MQTT session ended ({:?}); reconnecting in 3s", res);
                Timer::after(Duration::from_secs(3)).await;
            }
            Either::Second(_) => {
                warn!("Wi-Fi disconnected; reconnecting...");
                Timer::after(Duration::from_secs(2)).await;
            }
        }
    }
}

async fn resolve_broker(stack: Stack<'static>, host: &str) -> Result<IpAddress, ()> {
    if let Ok(v4) = host.parse::<Ipv4Addr>() {
        return Ok(IpAddress::Ipv4(v4));
    }
    let addrs = stack.dns_query(host, DnsQueryType::A).await.map_err(|_| ())?;
    addrs.first().copied().ok_or(())
}

async fn mqtt_session(stack: Stack<'static>, cfg: &NodeConfig) -> Result<(), ()> {
    let broker_ip = resolve_broker(stack, cfg.mqtt_host.as_str()).await?;
    let mut rx_buf = [0u8; 1024];
    let mut tx_buf = [0u8; 1024];
    let mut socket = TcpSocket::new(stack, &mut rx_buf, &mut tx_buf);
    socket.set_timeout(Some(Duration::from_secs(15)));
    socket.connect(IpEndpoint::new(broker_ip, cfg.mqtt_port)).await.map_err(|_| ())?;

    let mut pkt = [0u8; 640];
    let conn_len = build_connect(&mut pkt, cfg)?;
    socket.write_all(&pkt[..conn_len]).await.map_err(|_| ())?;
    socket.flush().await.map_err(|_| ())?;

    let mut ack = [0u8; 4];
    if socket.read(&mut ack).await.map_err(|_| ())? < 4 || ack[0] != 0x20 || ack[3] != 0x00 {
        return Err(());
    }
    info!("Connected to MQTT broker {}:{}", cfg.mqtt_host.as_str(), cfg.mqtt_port);

    let mut topic = heapless::String::<96>::new();
    let mut payload = heapless::String::<448>::new();
    let _ = write!(topic, "nowmesh/{}/status", cfg.node_id);
    mqtt_publish(&mut socket, &mut pkt, topic.as_str(), b"online", true).await?;

    for (idx, ep_prof) in cfg.endpoints.iter().copied().enumerate() {
        let ep = (idx + 1) as u8;
        match ep_prof {
            EndpointProfile::Unused => {}
            EndpointProfile::BinaryOutput { restore_mode, .. } => {
                topic.clear();
                payload.clear();
                let _ = write!(topic, "homeassistant/light/nowmesh_{}_ep{}/config", cfg.node_id, ep);
                let _ = write!(
                    payload,
                    r#"{{"name":"{} EP{}","uniq_id":"nowmesh_{}_ep{}","cmd_t":"nowmesh/{}/ep{}/set","stat_t":"nowmesh/{}/ep{}/state","avty_t":"nowmesh/{}/status","pl_on":"ON","pl_off":"OFF","dev":{{"ids":["nowmesh_{}"],"name":"{}","mf":"NowMesh","mdl":"ESP32-C3"}}}}"#,
                    cfg.device_name.as_str(), ep, cfg.node_id, ep, cfg.node_id, ep, cfg.node_id, ep, cfg.node_id, cfg.node_id, cfg.device_name.as_str(),
                );
                mqtt_publish(&mut socket, &mut pkt, topic.as_str(), payload.as_bytes(), true).await?;
                topic.clear();
                let _ = write!(topic, "nowmesh/{}/ep{}/state", cfg.node_id, ep);
                let init = if matches!(restore_mode, RestoreMode::AlwaysOn) { b"ON".as_slice() } else { b"OFF".as_slice() };
                mqtt_publish(&mut socket, &mut pkt, topic.as_str(), init, true).await?;
            }
            EndpointProfile::MomentaryInput { .. } => {
                topic.clear();
                payload.clear();
                let _ = write!(topic, "homeassistant/sensor/nowmesh_{}_ep{}/config", cfg.node_id, ep);
                let _ = write!(
                    payload,
                    r#"{{"name":"{} Btn{}","uniq_id":"nowmesh_{}_btn{}","stat_t":"nowmesh/{}/ep{}/event","avty_t":"nowmesh/{}/status","dev":{{"ids":["nowmesh_{}"],"name":"{}","mf":"NowMesh","mdl":"ESP32-C3"}}}}"#,
                    cfg.device_name.as_str(), ep, cfg.node_id, ep, cfg.node_id, ep, cfg.node_id, cfg.node_id, cfg.device_name.as_str(),
                );
                mqtt_publish(&mut socket, &mut pkt, topic.as_str(), payload.as_bytes(), true).await?;
            }
        }
    }

    topic.clear();
    let _ = write!(topic, "nowmesh/{}/+/set", cfg.node_id);
    mqtt_subscribe(&mut socket, &mut pkt, 1, topic.as_str()).await?;

    let mut read_buf = [0u8; 256];
    loop {
        match select(select(socket.read(&mut read_buf), MQTT_EVENT_CH.receive()), Timer::after(Duration::from_secs(20))).await {
            Either::First(Either::First(res)) => {
                let n = res.map_err(|_| ())?;
                if n == 0 { return Err(()); }
                handle_broker_packet(&read_buf[..n], cfg);
            }
            Either::First(Either::Second(ev)) => match ev {
                MqttEvent::State { ep, on } => {
                    topic.clear();
                    let _ = write!(topic, "nowmesh/{}/ep{}/state", cfg.node_id, ep);
                    mqtt_publish(&mut socket, &mut pkt, topic.as_str(), if on { b"ON" } else { b"OFF" }, true).await?;
                }
                MqttEvent::Button { ep, gesture } => {
                    topic.clear();
                    let _ = write!(topic, "nowmesh/{}/ep{}/event", cfg.node_id, ep);
                    let lbl = match gesture { Gesture::Single => b"single".as_slice(), Gesture::Double => b"double".as_slice(), Gesture::Long => b"long".as_slice() };
                    mqtt_publish(&mut socket, &mut pkt, topic.as_str(), lbl, false).await?;
                }
            },
            Either::Second(_) => {
                socket.write_all(&[0xC0, 0x00]).await.map_err(|_| ())?;
                socket.flush().await.map_err(|_| ())?;
            }
        }
    }
}

fn handle_broker_packet(buf: &[u8], cfg: &NodeConfig) {
    if buf.is_empty() || (buf[0] & 0xF0) != 0x30 { return; }
    let qos = (buf[0] >> 1) & 0x03;
    let (mut idx, mut rem_len, mut mult) = (1usize, 0usize, 1usize);
    loop {
        let Some(&b) = buf.get(idx) else { return };
        idx += 1;
        rem_len += ((b & 0x7F) as usize) * mult;
        mult *= 128;
        if (b & 0x80) == 0 { break; }
    }
    let end = (idx + rem_len).min(buf.len());
    if idx + 2 > end { return; }
    let topic_len = u16::from_be_bytes([buf[idx], buf[idx + 1]]) as usize;
    idx += 2;
    if idx + topic_len > end { return; }
    let Ok(topic) = core::str::from_utf8(&buf[idx..idx + topic_len]) else { return };
    idx += topic_len + if qos > 0 { 2 } else { 0 };
    if idx > end { return; }
    let msg = &buf[idx..end];

    let mut prefix = heapless::String::<32>::new();
    let _ = write!(prefix, "nowmesh/{}/ep", cfg.node_id);
    let Some(ep_str) = topic.strip_prefix(prefix.as_str()).and_then(|r| r.strip_suffix("/set")) else { return };
    let Ok(ep) = ep_str.parse::<u8>() else { return };
    if ep == 0 || (ep as usize) > MAX_ENDPOINTS { return; }

    let payload = if msg.eq_ignore_ascii_case(b"ON") || msg == b"1" { Payload::SetBinary(true) }
        else if msg.eq_ignore_ascii_case(b"OFF") || msg == b"0" { Payload::SetBinary(false) }
        else if msg.eq_ignore_ascii_case(b"TOGGLE") { Payload::Toggle }
        else { return; };

    let _ = crate::LOCAL_RX_CH.try_send(MeshFrame {
        net_id: cfg.net_id, origin_id: cfg.node_id, epoch: cfg.boot_epoch, seq_num: 0,
        ttl: DEFAULT_TTL, src_node: cfg.node_id, src_ep: 0, dst_node: cfg.node_id, dst_ep: ep, payload,
    });
}

fn encode_rem_len(mut len: usize, out: &mut [u8]) -> usize {
    let mut i = 0;
    loop {
        let mut b = (len % 128) as u8;
        len /= 128;
        if len > 0 { b |= 0x80; }
        out[i] = b;
        i += 1;
        if len == 0 { break; }
    }
    i
}

fn put_str(buf: &mut [u8], pos: &mut usize, s: &[u8]) -> Result<(), ()> {
    if *pos + 2 + s.len() > buf.len() { return Err(()); }
    buf[*pos..*pos + 2].copy_from_slice(&(s.len() as u16).to_be_bytes());
    *pos += 2;
    buf[*pos..*pos + s.len()].copy_from_slice(s);
    *pos += s.len();
    Ok(())
}

fn build_connect(pkt: &mut [u8; 640], cfg: &NodeConfig) -> Result<usize, ()> {
    let (mut body, mut pos) = ([0u8; 512], 0);
    put_str(&mut body, &mut pos, b"MQTT")?;
    body[pos] = 0x04;
    pos += 1;
    let (has_u, has_p) = (!cfg.mqtt_user.is_empty(), !cfg.mqtt_pass.is_empty());
    body[pos] = 0x26 | ((has_u as u8) << 7) | ((has_p as u8) << 6);
    pos += 1;
    body[pos..pos + 2].copy_from_slice(&30u16.to_be_bytes());
    pos += 2;
    let mut cid = heapless::String::<24>::new();
    let _ = write!(cid, "nowmesh-{}", cfg.node_id);
    put_str(&mut body, &mut pos, cid.as_bytes())?;
    let mut wt = heapless::String::<40>::new();
    let _ = write!(wt, "nowmesh/{}/status", cfg.node_id);
    put_str(&mut body, &mut pos, wt.as_bytes())?;
    put_str(&mut body, &mut pos, b"offline")?;
    if has_u { put_str(&mut body, &mut pos, cfg.mqtt_user.as_bytes())?; }
    if has_p { put_str(&mut body, &mut pos, cfg.mqtt_pass.as_bytes())?; }
    pkt[0] = 0x10;
    let hdr = 1 + encode_rem_len(pos, &mut pkt[1..5]);
    pkt[hdr..hdr + pos].copy_from_slice(&body[..pos]);
    Ok(hdr + pos)
}

async fn mqtt_publish(socket: &mut TcpSocket<'_>, pkt: &mut [u8; 640], topic: &str, payload: &[u8], retain: bool) -> Result<(), ()> {
    let rem_len = 2 + topic.len() + payload.len();
    pkt[0] = 0x30 | (retain as u8);
    let mut pos = 1 + encode_rem_len(rem_len, &mut pkt[1..5]);
    if pos + rem_len > pkt.len() { return Err(()); }
    pkt[pos..pos + 2].copy_from_slice(&(topic.len() as u16).to_be_bytes());
    pos += 2;
    pkt[pos..pos + topic.len()].copy_from_slice(topic.as_bytes());
    pos += topic.len();
    pkt[pos..pos + payload.len()].copy_from_slice(payload);
    pos += payload.len();
    socket.write_all(&pkt[..pos]).await.map_err(|_| ())?;
    socket.flush().await.map_err(|_| ())
}

async fn mqtt_subscribe(socket: &mut TcpSocket<'_>, pkt: &mut [u8; 640], pkt_id: u16, topic: &str) -> Result<(), ()> {
    let rem_len = 5 + topic.len();
    pkt[0] = 0x82;
    let mut pos = 1 + encode_rem_len(rem_len, &mut pkt[1..5]);
    pkt[pos..pos + 2].copy_from_slice(&pkt_id.to_be_bytes());
    pos += 2;
    pkt[pos..pos + 2].copy_from_slice(&(topic.len() as u16).to_be_bytes());
    pos += 2;
    pkt[pos..pos + topic.len()].copy_from_slice(topic.as_bytes());
    pos += topic.len();
    pkt[pos] = 0x00;
    socket.write_all(&pkt[..pos + 1]).await.map_err(|_| ())?;
    socket.flush().await.map_err(|_| ())
}
