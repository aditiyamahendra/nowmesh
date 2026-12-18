use core::fmt::Write as _;
use embassy_net::{tcp::TcpSocket, Stack};
use embassy_time::{with_timeout, Duration, Instant, Timer};

static PORTAL_HTML_GZ: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/portal.html.gz"));
const PORTAL_IDLE_TIMEOUT: Duration = Duration::from_secs(5 * 60);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PortalEndpointKind {
    Unused = 0,
    MomentaryInput = 1,
    BinaryOutput = 2,
    PowerMeter = 3,
    RockerInput = 4,
}

impl PortalEndpointKind {
    pub fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::MomentaryInput,
            2 => Self::BinaryOutput,
            3 => Self::PowerMeter,
            4 => Self::RockerInput,
            _ => Self::Unused,
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct PortalEndpoint {
    pub kind: PortalEndpointKind,
    pub gpio: u8,
    pub rx_gpio: u8,
    pub led_gpio: u8,
    pub active_low: bool,
    pub target_node: u8,
    pub target_ep: u8,
}

#[derive(Clone, Debug)]
pub struct PortalConfig {
    pub net_id: u16,
    pub node_id: u8,
    pub net_key: [u8; 16],
    pub can_relay: bool,
    pub heartbeat_sec: u16,
    pub udp_bridge: bool,
    pub wifi_ssid: [u8; 32],
    pub wifi_ssid_len: u8,
    pub wifi_pass: [u8; 64],
    pub wifi_pass_len: u8,
    pub mqtt_host: [u8; 64],
    pub mqtt_host_len: u8,
    pub mqtt_port: u16,
    pub mqtt_user: [u8; 32],
    pub mqtt_user_len: u8,
    pub mqtt_pass: [u8; 32],
    pub mqtt_pass_len: u8,
    pub endpoints: [PortalEndpoint; 8],
}

/// Runs the HTTP captive portal loop on `192.168.4.1:80`.
/// Calls `on_save` when the user submits new settings, or resets cleanly on exit / 5-min idle.
pub async fn run_portal<F>(stack: Stack<'_>, mut cfg: PortalConfig, mut on_save: F) -> !
where
    F: FnMut(&PortalConfig) -> bool,
{
    let mut rx_buf = [0u8; 1536];
    let mut tx_buf = [0u8; 1536];
    let mut req_buf = [0u8; 2048];
    let mut resp_buf = [0u8; 1280];
    let mut last_activity = Instant::now();

    loop {
        let elapsed = Instant::now().duration_since(last_activity);
        if elapsed >= PORTAL_IDLE_TIMEOUT {
            esp_hal::system::software_reset();
        }
        let remaining = PORTAL_IDLE_TIMEOUT - elapsed;

        let mut socket = TcpSocket::new(stack, &mut rx_buf, &mut tx_buf);
        socket.set_timeout(Some(Duration::from_secs(10)));

        match with_timeout(remaining, socket.accept(80)).await {
            Err(_) => {
                // Idle timeout expired while waiting for a connection.
                esp_hal::system::software_reset();
            }
            Ok(Err(_)) => {
                Timer::after(Duration::from_millis(50)).await;
                continue;
            }
            Ok(Ok(())) => {}
        }

        let len = read_http_request(&mut socket, &mut req_buf).await;
        if len == 0 {
            socket.close();
            continue;
        }

        let req = &req_buf[..len];
        if req.starts_with(b"GET / ") || req.starts_with(b"GET /index.html ") {
            last_activity = Instant::now();
            let mut hdr = heapless_str::<192>(&mut resp_buf);
            let _ = write!(
                hdr,
                "HTTP/1.1 200 OK\r\n\
                 Content-Type: text/html; charset=utf-8\r\n\
                 Content-Encoding: gzip\r\n\
                 Content-Length: {}\r\n\
                 Cache-Control: no-store\r\n\
                 Connection: close\r\n\r\n",
                PORTAL_HTML_GZ.len()
            );
            let hdr_len = hdr.len;
            if write_all(&mut socket, &resp_buf[..hdr_len]).await.is_ok() {
                let _ = write_all(&mut socket, PORTAL_HTML_GZ).await;
            }
        } else if req.starts_with(b"GET /api/scan ") {
            last_activity = Instant::now();
            let mut scan_buf = heapless::String::<1024>::new();
            if run_wifi_scan_lines(&mut scan_buf).await {
                let mut hdr_buf = [0u8; 160];
                let mut hdr = heapless_str::<160>(&mut hdr_buf);
                let _ = write!(
                    hdr,
                    "HTTP/1.1 200 OK\r\n\
                     Content-Type: text/plain; charset=utf-8\r\n\
                     Content-Length: {}\r\n\
                     Cache-Control: no-store\r\n\
                     Connection: close\r\n\r\n",
                    scan_buf.len()
                );
                let hdr_len = hdr.len;
                if write_all(&mut socket, &hdr_buf[..hdr_len]).await.is_ok() {
                    let _ = write_all(&mut socket, scan_buf.as_bytes()).await;
                }
            } else {
                let err = b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                let _ = write_all(&mut socket, err).await;
            }
        } else if req.starts_with(b"GET /api/config ") {
            last_activity = Instant::now();
            let body_len = serialize_config(&cfg, &mut resp_buf);
            let mut hdr_buf = [0u8; 160];
            let mut hdr = heapless_str::<160>(&mut hdr_buf);
            let _ = write!(
                hdr,
                "HTTP/1.1 200 OK\r\n\
                 Content-Type: text/plain; charset=utf-8\r\n\
                 Content-Length: {}\r\n\
                 Cache-Control: no-store\r\n\
                 Connection: close\r\n\r\n",
                body_len
            );
            let hdr_len = hdr.len;
            if write_all(&mut socket, &hdr_buf[..hdr_len]).await.is_ok() {
                let _ = write_all(&mut socket, &resp_buf[..body_len]).await;
            }
        } else if req.starts_with(b"POST /api/ping ") {
            last_activity = Instant::now();
            let ok = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nCache-Control: no-store\r\nConnection: close\r\n\r\nOK";
            let _ = write_all(&mut socket, ok).await;
        } else if req.starts_with(b"POST /api/exit ") {
            send_ok_and_reboot(&mut socket).await;
        } else if req.starts_with(b"POST /api/save ") {
            last_activity = Instant::now();
            if let Some(body) = split_body(req) {
                apply_form_body(&mut cfg, body);
                let default_node = cfg.node_id;
                for ep in cfg.endpoints.iter_mut() {
                    let t = ep.kind as u8;
                    if t == 0 {
                        ep.gpio = 255;
                        ep.rx_gpio = 255;
                        ep.led_gpio = 255;
                        ep.active_low = true;
                        ep.target_node = default_node;
                        ep.target_ep = 0;
                    } else {
                        if t != 3 {
                            ep.rx_gpio = 255;
                        }
                        if t != 1 {
                            ep.led_gpio = 255;
                        }
                        if t != 1 && t != 4 {
                            ep.target_node = default_node;
                            ep.target_ep = 0;
                        }
                    }
                }
                if validate_endpoint_gpios(&cfg.endpoints) && on_save(&cfg) {
                    send_ok_and_reboot(&mut socket).await;
                }
            }
            let err = b"HTTP/1.1 400 Bad Request\r\nContent-Length: 5\r\nConnection: close\r\n\r\nERROR";
            let _ = write_all(&mut socket, err).await;
        } else {
            // Uncompressed 302 redirect for OS captive portal probes (/generate_204, /hotspot-detect.html, etc.)
            // Intentionally does NOT reset `last_activity` so background probes cannot keep the portal open forever.
            let redir = b"HTTP/1.1 302 Found\r\n\
                          Location: http://192.168.4.1/\r\n\
                          Content-Length: 0\r\n\
                          Connection: close\r\n\r\n";
            let _ = write_all(&mut socket, redir).await;
        }

        let _ = socket.flush().await;
        socket.close();
    }
}

async fn send_ok_and_reboot(socket: &mut TcpSocket<'_>) -> ! {
    let ok = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nCache-Control: no-store\r\nConnection: close\r\n\r\nOK";
    let _ = write_all(socket, ok).await;
    let _ = socket.flush().await;
    socket.close();
    Timer::after(Duration::from_millis(400)).await;
    esp_hal::system::software_reset();
}

async fn read_http_request(socket: &mut TcpSocket<'_>, buf: &mut [u8]) -> usize {
    let mut total = 0;
    let mut expected_total: Option<usize> = None;

    while total < buf.len() {
        match socket.read(&mut buf[total..]).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                total += n;
                if expected_total.is_none() {
                    if let Some(hdr_end) = find_subslice(&buf[..total], b"\r\n\r\n") {
                        let body_start = hdr_end + 4;
                        let content_len = parse_content_length(&buf[..hdr_end]).unwrap_or(0);
                        expected_total = Some(body_start + content_len);
                    }
                }
                if let Some(exp) = expected_total {
                    if total >= exp {
                        break;
                    }
                }
            }
        }
    }
    total
}

async fn write_all(socket: &mut TcpSocket<'_>, mut data: &[u8]) -> Result<(), ()> {
    while !data.is_empty() {
        match socket.write(data).await {
            Ok(0) | Err(_) => return Err(()),
            Ok(n) => data = &data[n..],
        }
    }
    Ok(())
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn split_body(req: &[u8]) -> Option<&[u8]> {
    find_subslice(req, b"\r\n\r\n").map(|i| &req[i + 4..])
}

fn parse_content_length(headers: &[u8]) -> Option<usize> {
    let text = core::str::from_utf8(headers).ok()?;
    for line in text.split("\r\n") {
        if line.len() > 15 && line[..15].eq_ignore_ascii_case("content-length:") {
            return line[15..].trim().parse().ok();
        }
    }
    None
}

fn serialize_config(cfg: &PortalConfig, out: &mut [u8]) -> usize {
    let mut w = SliceWriter::new(out);
    let _ = writeln!(w, "net_id={}", cfg.net_id);
    let _ = writeln!(w, "node_id={}", cfg.node_id);
    let _ = write!(w, "net_key=");
    for b in cfg.net_key {
        let _ = write!(w, "{:02x}", b);
    }
    let _ = writeln!(w);
    let _ = writeln!(w, "can_relay={}", cfg.can_relay as u8);
    let _ = writeln!(w, "heartbeat_sec={}", cfg.heartbeat_sec);
    let _ = writeln!(w, "udp_bridge={}", cfg.udp_bridge as u8);

    write_str_kv(&mut w, "wifi_ssid", &cfg.wifi_ssid[..cfg.wifi_ssid_len as usize]);
    write_str_kv(&mut w, "mqtt_host", &cfg.mqtt_host[..cfg.mqtt_host_len as usize]);
    let _ = writeln!(w, "mqtt_port={}", cfg.mqtt_port);
    write_str_kv(&mut w, "mqtt_user", &cfg.mqtt_user[..cfg.mqtt_user_len as usize]);

    for (i, ep) in cfg.endpoints.iter().enumerate() {
        let idx = i + 1;
        let _ = writeln!(w, "ep{}_type={}", idx, ep.kind as u8);
        if ep.gpio != 255 || ep.rx_gpio != 255 || ep.led_gpio != 255 {
            let _ = writeln!(w, "ep{}_pin={}", idx, ep.gpio);
            let _ = writeln!(w, "ep{}_rx={}", idx, ep.rx_gpio);
            let _ = writeln!(w, "ep{}_led={}", idx, ep.led_gpio);
        }
        let _ = writeln!(w, "ep{}_inv={}", idx, ep.active_low as u8);
        let _ = writeln!(w, "ep{}_tnode={}", idx, ep.target_node);
        let _ = writeln!(w, "ep{}_tep={}", idx, ep.target_ep);
    }
    w.len
}

fn write_str_kv(w: &mut SliceWriter<'_>, key: &str, bytes: &[u8]) {
    if let Ok(s) = core::str::from_utf8(bytes) {
        let _ = writeln!(w, "{}={}", key, s);
    }
}

fn apply_form_body(cfg: &mut PortalConfig, body: &[u8]) {
    let Ok(text) = core::str::from_utf8(body) else { return };
    for line in text.split('\n') {
        let line = line.trim_end_matches('\r');
        let Some((k, v)) = line.split_once('=') else { continue };
        match k {
            "net_id" => if let Ok(n) = v.parse() { cfg.net_id = n; },
            "node_id" => if let Ok(n) = v.parse() { cfg.node_id = n; },
            "net_key" if v.len() == 32 => {
                for i in 0..16 {
                    if let Ok(byte) = u8::from_str_radix(&v[i * 2..i * 2 + 2], 16) {
                        cfg.net_key[i] = byte;
                    }
                }
            }
            "can_relay" => cfg.can_relay = v == "1",
            "heartbeat_sec" => if let Ok(n) = v.parse() { cfg.heartbeat_sec = n; },
            "udp_bridge" => cfg.udp_bridge = v == "1",
            "wifi_ssid" => copy_str(v, &mut cfg.wifi_ssid, &mut cfg.wifi_ssid_len),
            "wifi_pass" if !v.is_empty() => copy_str(v, &mut cfg.wifi_pass, &mut cfg.wifi_pass_len),
            "mqtt_host" => copy_str(v, &mut cfg.mqtt_host, &mut cfg.mqtt_host_len),
            "mqtt_port" => if let Ok(n) = v.parse() { cfg.mqtt_port = n; },
            "mqtt_user" => copy_str(v, &mut cfg.mqtt_user, &mut cfg.mqtt_user_len),
            "mqtt_pass" if !v.is_empty() => copy_str(v, &mut cfg.mqtt_pass, &mut cfg.mqtt_pass_len),
            _ if k.starts_with("ep") && k.len() >= 6 && k.as_bytes()[3] == b'_' => {
                let d = k.as_bytes()[2];
                if (b'1'..=b'8').contains(&d) {
                    let idx = (d - b'1') as usize;
                    if k.ends_with("_type") {
                        if let Ok(t) = v.parse::<u8>() {
                            cfg.endpoints[idx].kind = PortalEndpointKind::from_u8(t);
                        }
                    } else if k.ends_with("_pin") {
                        if let Ok(p) = v.parse::<u8>() {
                            cfg.endpoints[idx].gpio = p;
                        }
                    } else if k.ends_with("_rx") {
                        if let Ok(p) = v.parse::<u8>() {
                            cfg.endpoints[idx].rx_gpio = p;
                        }
                    } else if k.ends_with("_led") {
                        if let Ok(p) = v.parse::<u8>() {
                            cfg.endpoints[idx].led_gpio = p;
                        }
                    } else if k.ends_with("_inv") {
                        cfg.endpoints[idx].active_low = v != "0";
                    } else if k.ends_with("_tnode") {
                        if let Ok(n) = v.parse::<u8>() {
                            cfg.endpoints[idx].target_node = n;
                        }
                    } else if k.ends_with("_tep") {
                        if let Ok(e) = v.parse::<u8>() {
                            cfg.endpoints[idx].target_ep = e;
                        }
                    }
                }
            }
            _ => {}
        }
    }
}

fn copy_str(src: &str, dst: &mut [u8], out_len: &mut u8) {
    let bytes = src.as_bytes();
    let n = bytes.len().min(dst.len());
    dst[..n].copy_from_slice(&bytes[..n]);
    *out_len = n as u8;
}

struct SliceWriter<'a> {
    buf: &'a mut [u8],
    len: usize,
}

impl<'a> SliceWriter<'a> {
    fn new(buf: &'a mut [u8]) -> Self {
        Self { buf, len: 0 }
    }
}

impl core::fmt::Write for SliceWriter<'_> {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        let bytes = s.as_bytes();
        let avail = self.buf.len().saturating_sub(self.len);
        let n = bytes.len().min(avail);
        self.buf[self.len..self.len + n].copy_from_slice(&bytes[..n]);
        self.len += n;
        Ok(())
    }
}

fn heapless_str<'a, const N: usize>(buf: &'a mut [u8]) -> SliceWriter<'a> {
    SliceWriter::new(buf)
}

// --- Wi-Fi Scan & GPIO Validation Helpers for Portal ---
pub static PORTAL_WIFI_CTRL: embassy_sync::mutex::Mutex<
    embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex,
    Option<esp_radio::wifi::WifiController<'static>>,
> = embassy_sync::mutex::Mutex::new(None);

pub async fn run_wifi_scan_lines(out: &mut heapless::String<1024>) -> bool {
    use core::fmt::Write as _;
    use esp_radio::wifi::{AuthMethod, ScanConfig};

    let mut guard = PORTAL_WIFI_CTRL.lock().await;
    let Some(ctrl) = guard.as_mut() else {
        return false;
    };
    let Ok(aps) = ctrl.scan_with_config_async(ScanConfig::default()).await else {
        return false;
    };

    let mut top: [Option<(heapless::String<32>, i8, u8)>; 20] = [const { None }; 20];
    let mut count = 0usize;

    for ap in aps.iter() {
        let mut ssid = heapless::String::<32>::new();
        for ch in ap.ssid.as_str().chars() {
            if ch != '\r' && ch != '\n' && ch != '|' {
                let _ = ssid.push(ch);
            }
        }
        if ssid.is_empty() {
            continue;
        }
        let rssi = ap.signal_strength;
        let auth = match ap.auth_method {
            Some(AuthMethod::None) => 0u8,
            _ => 1u8,
        };

        if let Some(existing) = top[..count].iter_mut().flatten().find(|e| e.0 == ssid) {
            if rssi > existing.1 {
                existing.1 = rssi;
                existing.2 = auth;
            }
            continue;
        }

        if count < top.len() {
            top[count] = Some((ssid, rssi, auth));
            count += 1;
        } else if let Some((min_idx, min_rssi)) = top
            .iter()
            .enumerate()
            .filter_map(|(idx, slot)| slot.as_ref().map(|v| (idx, v.1)))
            .min_by_key(|&(_, r)| r)
        {
            if rssi > min_rssi {
                top[min_idx] = Some((ssid, rssi, auth));
            }
        }
    }

    top[..count].sort_unstable_by(|a, b| {
        let ra = a.as_ref().map(|v| v.1).unwrap_or(i8::MIN);
        let rb = b.as_ref().map(|v| v.1).unwrap_or(i8::MIN);
        rb.cmp(&ra)
    });

    for entry in top[..count].iter().flatten() {
        if out.capacity() - out.len() < 42 {
            break;
        }
        let _ = writeln!(out, "{}|{}|{}", entry.0, entry.1, entry.2);
    }
    true
}

pub fn validate_endpoint_gpios(endpoints: &[PortalEndpoint]) -> bool {
    let mut used_mask: u32 = 0;
    for ep in endpoints {
        let t = ep.kind as u8;
        if t == 0 {
            continue;
        }
        if !matches!(ep.gpio, 0 | 1 | 3 | 4 | 5 | 6 | 7 | 10 | 20 | 21) {
            return false;
        }
        if (used_mask & (1u32 << ep.gpio)) != 0 {
            return false;
        }
        used_mask |= 1u32 << ep.gpio;

        if t == 3 {
            if !matches!(ep.rx_gpio, 0 | 1 | 3 | 4 | 5 | 6 | 7 | 10 | 20 | 21) {
                return false;
            }
            if (used_mask & (1u32 << ep.rx_gpio)) != 0 {
                return false;
            }
            used_mask |= 1u32 << ep.rx_gpio;
        }

        if t == 1 && ep.led_gpio != 255 {
            if !matches!(ep.led_gpio, 0 | 1 | 3 | 4 | 5 | 6 | 7 | 10 | 20 | 21) {
                return false;
            }
            if (used_mask & (1u32 << ep.led_gpio)) != 0 {
                return false;
            }
            used_mask |= 1u32 << ep.led_gpio;
        }
    }
    true
}