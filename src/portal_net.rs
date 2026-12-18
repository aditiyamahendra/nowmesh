//! Layer-2 DHCPv4 (UDP 67/68) and Captive DNS (UDP 53) wrapper for the SoftAP driver.
//! Wraps the SoftAP `WifiDevice` directly inside `embassy_net::new(...)` so no extra
//! task or `StackResources` slot is required and `0.0.0.0 -> 255.255.255.255` broadcasts work.

use alloc::boxed::Box;
use core::task::{Context, Waker};
use embassy_net::driver::{
    Capabilities, Driver, HardwareAddress, LinkState, RxToken, TxToken,
};

const MAX_FRAME_LEN: usize = 576;
const MAX_QUEUED_REPLIES: usize = 4;
const MAX_LEASES: usize = 8;
const DHCP_COOKIE: [u8; 4] = [99, 130, 83, 99];

struct ReplySlot {
    len: usize,
    data: [u8; MAX_FRAME_LEN],
}

impl ReplySlot {
    const fn empty() -> Self {
        Self {
            len: 0,
            data: [0u8; MAX_FRAME_LEN],
        }
    }
}

struct ReplyQueue {
    slots: [ReplySlot; MAX_QUEUED_REPLIES],
    head: usize,
    tail: usize,
}

impl ReplyQueue {
    const fn new() -> Self {
        Self {
            slots: [
                ReplySlot::empty(),
                ReplySlot::empty(),
                ReplySlot::empty(),
                ReplySlot::empty(),
            ],
            head: 0,
            tail: 0,
        }
    }

    fn is_empty(&self) -> bool {
        self.head == self.tail
    }

    fn is_full(&self) -> bool {
        self.tail.wrapping_sub(self.head) >= MAX_QUEUED_REPLIES
    }

    fn peek(&self) -> Option<&[u8]> {
        if self.is_empty() {
            return None;
        }
        let slot = &self.slots[self.head % MAX_QUEUED_REPLIES];
        Some(&slot.data[..slot.len])
    }

    fn pop(&mut self) {
        if !self.is_empty() {
            self.head = self.head.wrapping_add(1);
        }
    }

    fn push_slot(&mut self) -> Option<&mut [u8; MAX_FRAME_LEN]> {
        if self.is_full() {
            return None;
        }
        let idx = self.tail % MAX_QUEUED_REPLIES;
        Some(&mut self.slots[idx].data)
    }

    fn commit(&mut self, len: usize) {
        let idx = self.tail % MAX_QUEUED_REPLIES;
        self.slots[idx].len = len;
        self.tail = self.tail.wrapping_add(1);
    }
}

struct LeaseTable {
    entries: [([u8; 6], u8); MAX_LEASES],
    count: usize,
    next_octet: u8,
}

impl LeaseTable {
    const fn new() -> Self {
        Self {
            entries: [([0u8; 6], 0); MAX_LEASES],
            count: 0,
            next_octet: 2,
        }
    }

    fn lookup_idx(&self, mac: &[u8; 6]) -> Option<usize> {
        let mut i = 0;
        while i < self.count {
            if &self.entries[i].0 == mac {
                return Some(i);
            }
            i += 1;
        }
        None
    }

    fn octet_used_by_other(&self, octet: u8, mac: &[u8; 6]) -> bool {
        let mut i = 0;
        while i < self.count {
            if self.entries[i].1 == octet && &self.entries[i].0 != mac {
                return true;
            }
            i += 1;
        }
        false
    }

    fn pick_free(&mut self, mac: &[u8; 6]) -> u8 {
        let mut tries = 0;
        while tries < 20 {
            let candidate = self.next_octet;
            self.next_octet = if self.next_octet >= 21 {
                2
            } else {
                self.next_octet + 1
            };
            if !self.octet_used_by_other(candidate, mac) {
                return candidate;
            }
            tries += 1;
        }
        2
    }

    fn assign(&mut self, mac: [u8; 6], preferred: Option<u8>) -> u8 {
        let existing = self.lookup_idx(&mac);
        let octet = if let Some(pref) = preferred {
            if (2..=254).contains(&pref) && !self.octet_used_by_other(pref, &mac) {
                pref
            } else if let Some(idx) = existing {
                return self.entries[idx].1;
            } else {
                self.pick_free(&mac)
            }
        } else if let Some(idx) = existing {
            return self.entries[idx].1;
        } else {
            self.pick_free(&mac)
        };

        if let Some(idx) = existing {
            self.entries[idx].1 = octet;
        } else if self.count < MAX_LEASES {
            self.entries[self.count] = (mac, octet);
            self.count += 1;
        } else {
            let idx = (self.next_octet as usize) % MAX_LEASES;
            self.entries[idx] = (mac, octet);
        }
        octet
    }
}

struct PortalState {
    replies: ReplyQueue,
    leases: LeaseTable,
    ip_id: u16,
}

impl PortalState {
    const fn new() -> Self {
        Self {
            replies: ReplyQueue::new(),
            leases: LeaseTable::new(),
            ip_id: 1,
        }
    }

    fn next_ip_id(&mut self) -> u16 {
        let id = self.ip_id;
        self.ip_id = self.ip_id.wrapping_add(1);
        id
    }
}

pub struct PortalNetDriver<D> {
    inner: D,
    ap_ip: [u8; 4],
    ap_mac: [u8; 6],
    state: Box<PortalState>,
}

impl<D: Driver> PortalNetDriver<D> {
    pub fn new(inner: D, ap_ip: [u8; 4]) -> Self {
        let ap_mac = match inner.hardware_address() {
            HardwareAddress::Ethernet(mac) => mac,
            #[allow(unreachable_patterns)]
            _ => [0u8; 6],
        };
        Self {
            inner,
            ap_ip,
            ap_mac,
            state: Box::new(PortalState::new()),
        }
    }

    fn flush_replies(&mut self, cx: &mut Context<'_>) {
        while let Some(frame) = self.state.replies.peek() {
            if let Some(tx) = self.inner.transmit(cx) {
                let len = frame.len();
                tx.consume(len, |out| {
                    if out.len() >= len {
                        out[..len].copy_from_slice(frame);
                    }
                });
                self.state.replies.pop();
            } else {
                cx.waker().wake_by_ref();
                break;
            }
        }
    }
}

pub struct PortalRxToken<'a, R> {
    inner: R,
    ap_ip: [u8; 4],
    ap_mac: [u8; 6],
    state: &'a mut PortalState,
    waker: Waker,
}

impl<'a, R: RxToken> RxToken for PortalRxToken<'a, R> {
    fn consume<Res, F>(self, f: F) -> Res
    where
        F: FnOnce(&mut [u8]) -> Res,
    {
        let ap_ip = self.ap_ip;
        let ap_mac = self.ap_mac;
        let state = self.state;
        let waker = self.waker;
        self.inner.consume(|buf| {
            if handle_ap_packet(buf, ap_ip, ap_mac, state) {
                waker.wake();
                // Rewrite EtherType to IEEE 802 Local Experimental (0x88B5) so
                // smoltcp drops this frame quietly instead of sending ICMP unreachable.
                if buf.len() >= 14 {
                    buf[12] = 0x88;
                    buf[13] = 0xB5;
                }
            }
            f(buf)
        })
    }
}

impl<D: Driver> Driver for PortalNetDriver<D> {
    type RxToken<'a>
        = PortalRxToken<'a, D::RxToken<'a>>
    where
        Self: 'a;
    type TxToken<'a>
        = D::TxToken<'a>
    where
        Self: 'a;

    fn receive(&mut self, cx: &mut Context<'_>) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        if self.ap_mac == [0u8; 6] {
            if let HardwareAddress::Ethernet(mac) = self.inner.hardware_address() {
                self.ap_mac = mac;
            }
        }
        self.flush_replies(cx);
        let (rx, tx) = self.inner.receive(cx)?;
        Some((
            PortalRxToken {
                inner: rx,
                ap_ip: self.ap_ip,
                ap_mac: self.ap_mac,
                state: &mut self.state,
                waker: cx.waker().clone(),
            },
            tx,
        ))
    }

    fn transmit(&mut self, cx: &mut Context<'_>) -> Option<Self::TxToken<'_>> {
        self.flush_replies(cx);
        self.inner.transmit(cx)
    }

    fn link_state(&mut self, cx: &mut Context<'_>) -> LinkState {
        self.flush_replies(cx);
        self.inner.link_state(cx)
    }

    fn capabilities(&self) -> Capabilities {
        self.inner.capabilities()
    }

    fn hardware_address(&self) -> HardwareAddress {
        self.inner.hardware_address()
    }
}

fn handle_ap_packet(buf: &[u8], ap_ip: [u8; 4], ap_mac: [u8; 6], state: &mut PortalState) -> bool {
    if buf.len() < 42 {
        return false;
    }
    // Ethernet IPv4 check
    if buf[12] != 0x08 || buf[13] != 0x00 {
        return false;
    }
    if (buf[14] >> 4) != 4 {
        return false;
    }
    let ihl = ((buf[14] & 0x0F) as usize) * 4;
    if ihl < 20 || buf.len() < 14 + ihl + 8 {
        return false;
    }
    // Skip fragmented IPv4 packets
    let frag = u16::from_be_bytes([buf[20], buf[21]]);
    if (frag & 0x3FFF) != 0 {
        return false;
    }
    // UDP only (protocol 17)
    if buf[23] != 17 {
        return false;
    }
    let udp_off = 14 + ihl;
    let src_port = u16::from_be_bytes([buf[udp_off], buf[udp_off + 1]]);
    let dst_port = u16::from_be_bytes([buf[udp_off + 2], buf[udp_off + 3]]);
    let udp_len = u16::from_be_bytes([buf[udp_off + 4], buf[udp_off + 5]]) as usize;
    if udp_len < 8 || udp_off + udp_len > buf.len() {
        return false;
    }
    let payload = &buf[udp_off + 8..udp_off + udp_len];

    let mut src_mac = [0u8; 6];
    src_mac.copy_from_slice(&buf[6..12]);
    let mut src_ip = [0u8; 4];
    src_ip.copy_from_slice(&buf[26..30]);

    if dst_port == 67 {
        return handle_dhcp(payload, src_mac, ap_ip, ap_mac, state);
    }
    if dst_port == 53 && src_ip != [0, 0, 0, 0] {
        return handle_dns(payload, src_mac, src_ip, src_port, ap_ip, ap_mac, state);
    }
    false
}

fn handle_dhcp(
    req: &[u8],
    src_mac: [u8; 6],
    ap_ip: [u8; 4],
    ap_mac: [u8; 6],
    state: &mut PortalState,
) -> bool {
    if req.len() < 240 || req[0] != 1 || req[1] != 1 || req[2] != 6 {
        return false;
    }
    if req[236..240] != DHCP_COOKIE {
        return false;
    }

    let mut msg_type: u8 = 0;
    let mut req_ip: Option<[u8; 4]> = None;
    let mut server_id: Option<[u8; 4]> = None;

    let mut i = 240;
    while i < req.len() {
        let code = req[i];
        if code == 255 {
            break;
        }
        if code == 0 {
            i += 1;
            continue;
        }
        if i + 1 >= req.len() {
            break;
        }
        let len = req[i + 1] as usize;
        if i + 2 + len > req.len() {
            break;
        }
        let val = &req[i + 2..i + 2 + len];
        match (code, len) {
            (53, 1) => msg_type = val[0],
            (50, 4) => req_ip = Some([val[0], val[1], val[2], val[3]]),
            (54, 4) => server_id = Some([val[0], val[1], val[2], val[3]]),
            _ => {}
        }
        i += 2 + len;
    }

    let mut client_mac = [0u8; 6];
    client_mac.copy_from_slice(&req[28..34]);
    let ciaddr = [req[12], req[13], req[14], req[15]];
    let bcast_flag = (u16::from_be_bytes([req[10], req[11]]) & 0x8000) != 0;

    let (reply_type, yiaddr, dst_mac, dst_ip) = match msg_type {
        // DHCPDISCOVER -> DHCPOFFER
        1 => {
            let pref = match req_ip {
                Some(ip) if ip[0..3] == ap_ip[0..3] => Some(ip[3]),
                _ => None,
            };
            let octet = state.leases.assign(client_mac, pref);
            let offered = [ap_ip[0], ap_ip[1], ap_ip[2], octet];
            let (dm, di) = if bcast_flag {
                ([0xFF; 6], [255, 255, 255, 255])
            } else {
                (src_mac, offered)
            };
            log::info!(
                "Portal DHCP OFFER {}.{}.{}.{} -> {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                offered[0], offered[1], offered[2], offered[3],
                client_mac[0], client_mac[1], client_mac[2],
                client_mac[3], client_mac[4], client_mac[5]
            );
            (2u8, offered, dm, di)
        }
        // DHCPREQUEST -> DHCPACK (or DHCPNAK if client asks for another subnet)
        3 => {
            if let Some(sid) = server_id {
                if sid != ap_ip {
                    return true;
                }
            }
            let asked = req_ip.unwrap_or(ciaddr);
            if asked != [0, 0, 0, 0]
                && (asked[0..3] != ap_ip[0..3] || asked[3] < 2 || asked[3] == 255 || asked == ap_ip)
            {
                log::info!(
                    "Portal DHCP NAK (requested {}.{}.{}.{})",
                    asked[0], asked[1], asked[2], asked[3]
                );
                (6u8, [0, 0, 0, 0], [0xFF; 6], [255, 255, 255, 255])
            } else {
                let pref = if asked != [0, 0, 0, 0] {
                    Some(asked[3])
                } else {
                    None
                };
                let octet = state.leases.assign(client_mac, pref);
                let assigned = [ap_ip[0], ap_ip[1], ap_ip[2], octet];
                let (dm, di) = if bcast_flag {
                    ([0xFF; 6], [255, 255, 255, 255])
                } else if ciaddr != [0, 0, 0, 0] {
                    (src_mac, ciaddr)
                } else {
                    (src_mac, assigned)
                };
                log::info!(
                    "Portal DHCP ACK {}.{}.{}.{} -> {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                    assigned[0], assigned[1], assigned[2], assigned[3],
                    client_mac[0], client_mac[1], client_mac[2],
                    client_mac[3], client_mac[4], client_mac[5]
                );
                (5u8, assigned, dm, di)
            }
        }
        // DHCPDECLINE / DHCPRELEASE: consume quietly
        4 | 7 => return true,
        _ => return false,
    };

    const DHCP_LEN: usize = 300;
    const FRAME_LEN: usize = 42 + DHCP_LEN;
    const OPT_OFF: usize = 240;
    let ip_id = state.next_ip_id();
    let Some(frame) = state.replies.push_slot() else {
        return true;
    };
    let payload = &mut frame[42..FRAME_LEN];
    payload.fill(0);

    payload[0] = 2; // BOOTREPLY
    payload[1] = 1; // Ethernet
    payload[2] = 6; // MAC length
    payload[4..8].copy_from_slice(&req[4..8]); // xid
    payload[10..12].copy_from_slice(&req[10..12]); // flags
    payload[16..20].copy_from_slice(&yiaddr); // yiaddr
    if reply_type != 6 {
        payload[20..24].copy_from_slice(&ap_ip); // siaddr
    }
    payload[28..44].copy_from_slice(&req[28..44]); // chaddr
    payload[236..240].copy_from_slice(&DHCP_COOKIE);

    if reply_type == 6 {
        let opts: [u8; 10] = [
            53, 1, 6, // Message type: NAK
            54, 4, ap_ip[0], ap_ip[1], ap_ip[2], ap_ip[3], // Server ID
            255, // END
        ];
        payload[OPT_OFF..OPT_OFF + opts.len()].copy_from_slice(&opts);
    } else {
        let opts: [u8; 46] = [
            53, 1, reply_type, // Message type
            54, 4, ap_ip[0], ap_ip[1], ap_ip[2], ap_ip[3], // Server ID
            51, 4, 0x00, 0x00, 0x0E, 0x10, // Lease time: 3600s
            58, 4, 0x00, 0x00, 0x07, 0x08, // Renewal T1: 1800s
            59, 4, 0x00, 0x00, 0x0C, 0x4E, // Rebinding T2: 3150s
            1, 4, 255, 255, 255, 0, // Subnet mask
            3, 4, ap_ip[0], ap_ip[1], ap_ip[2], ap_ip[3], // Router
            6, 4, ap_ip[0], ap_ip[1], ap_ip[2], ap_ip[3], // DNS server
            255, // END
        ];
        payload[OPT_OFF..OPT_OFF + opts.len()].copy_from_slice(&opts);
    }

    write_eth_ipv4_udp_headers(frame, dst_mac, ap_mac, ap_ip, dst_ip, 67, 68, DHCP_LEN, ip_id);
    state.replies.commit(FRAME_LEN);
    true
}

fn handle_dns(
    req: &[u8],
    src_mac: [u8; 6],
    src_ip: [u8; 4],
    src_port: u16,
    ap_ip: [u8; 4],
    ap_mac: [u8; 6],
    state: &mut PortalState,
) -> bool {
    if req.len() < 12 {
        return false;
    }
    // Standard query only (QR == 0, OPCODE == 0) with at least 1 question
    if (req[2] & 0xF8) != 0 {
        return false;
    }
    let qdcount = u16::from_be_bytes([req[4], req[5]]);
    if qdcount == 0 {
        return false;
    }

    let mut pos = 12usize;
    loop {
        if pos >= req.len() {
            return false;
        }
        let len = req[pos] as usize;
        if len == 0 {
            pos += 1;
            break;
        }
        if (len & 0xC0) != 0 || len > 63 || pos + 1 + len >= req.len() {
            return false;
        }
        pos += 1 + len;
    }
    if pos + 4 > req.len() {
        return false;
    }
    let qtype = u16::from_be_bytes([req[pos], req[pos + 1]]);
    let q_end = pos + 4;
    let send_a = qtype == 1 || qtype == 255; // A or ANY; return NODATA for AAAA/HTTPS/etc.
    let dns_len = q_end + if send_a { 16 } else { 0 };
    if dns_len > 512 || 42 + dns_len > MAX_FRAME_LEN {
        return false;
    }

    let ip_id = state.next_ip_id();
    let Some(frame) = state.replies.push_slot() else {
        return true;
    };
    let out = &mut frame[42..42 + dns_len];
    out[0..2].copy_from_slice(&req[0..2]); // Transaction ID
    out[2] = 0x84 | (req[2] & 0x01); // QR=1, AA=1, preserve RD
    out[3] = 0x80; // RA=1, RCODE=0 (NOERROR)
    out[4..6].copy_from_slice(&[0, 1]); // QDCOUNT = 1
    out[6..8].copy_from_slice(&(if send_a { 1u16 } else { 0u16 }).to_be_bytes()); // ANCOUNT
    out[8..12].copy_from_slice(&[0, 0, 0, 0]); // NSCOUNT=0, ARCOUNT=0
    out[12..q_end].copy_from_slice(&req[12..q_end]);

    if send_a {
        let ans: [u8; 16] = [
            0xC0, 0x0C, // Name pointer to offset 12
            0x00, 0x01, // Type A
            0x00, 0x01, // Class IN
            0x00, 0x00, 0x00, 0x3C, // TTL: 60s
            0x00, 0x04, // RDLENGTH: 4
            ap_ip[0], ap_ip[1], ap_ip[2], ap_ip[3],
        ];
        out[q_end..q_end + 16].copy_from_slice(&ans);
    }

    write_eth_ipv4_udp_headers(
        frame,
        src_mac,
        ap_mac,
        ap_ip,
        src_ip,
        53,
        src_port,
        dns_len,
        ip_id,
    );
    state.replies.commit(42 + dns_len);
    true
}

fn inet_checksum_update(mut sum: u32, data: &[u8]) -> u32 {
    let mut i = 0;
    while i + 1 < data.len() {
        sum += u16::from_be_bytes([data[i], data[i + 1]]) as u32;
        i += 2;
    }
    if i < data.len() {
        sum += ((data[i] as u16) << 8) as u32;
    }
    sum
}

fn inet_checksum_finalize(mut sum: u32) -> u16 {
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

#[allow(clippy::too_many_arguments)]
fn write_eth_ipv4_udp_headers(
    frame: &mut [u8],
    dst_mac: [u8; 6],
    src_mac: [u8; 6],
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    src_port: u16,
    dst_port: u16,
    payload_len: usize,
    ip_id: u16,
) {
    // Ethernet header (0..14)
    frame[0..6].copy_from_slice(&dst_mac);
    frame[6..12].copy_from_slice(&src_mac);
    frame[12..14].copy_from_slice(&[0x08, 0x00]);

    // IPv4 header (14..34)
    let udp_len = (8 + payload_len) as u16;
    let ip_total = 20u16 + udp_len;
    frame[14] = 0x45;
    frame[15] = 0x00;
    frame[16..18].copy_from_slice(&ip_total.to_be_bytes());
    frame[18..20].copy_from_slice(&ip_id.to_be_bytes());
    frame[20..22].copy_from_slice(&[0x00, 0x00]);
    frame[22] = 64; // TTL
    frame[23] = 17; // UDP
    frame[24..26].copy_from_slice(&[0x00, 0x00]);
    frame[26..30].copy_from_slice(&src_ip);
    frame[30..34].copy_from_slice(&dst_ip);
    let ip_csum = inet_checksum_finalize(inet_checksum_update(0, &frame[14..34]));
    frame[24..26].copy_from_slice(&ip_csum.to_be_bytes());

    // UDP header (34..42)
    frame[34..36].copy_from_slice(&src_port.to_be_bytes());
    frame[36..38].copy_from_slice(&dst_port.to_be_bytes());
    frame[38..40].copy_from_slice(&udp_len.to_be_bytes());
    frame[40..42].copy_from_slice(&[0x00, 0x00]);

    let pseudo: [u8; 12] = [
        src_ip[0], src_ip[1], src_ip[2], src_ip[3],
        dst_ip[0], dst_ip[1], dst_ip[2], dst_ip[3],
        0, 17,
        (udp_len >> 8) as u8, (udp_len & 0xFF) as u8,
    ];
    let mut sum = inet_checksum_update(0, &pseudo);
    sum = inet_checksum_update(sum, &frame[34..42 + payload_len]);
    let mut udp_csum = inet_checksum_finalize(sum);
    if udp_csum == 0 {
        udp_csum = 0xFFFF;
    }
    frame[40..42].copy_from_slice(&udp_csum.to_be_bytes());
}
