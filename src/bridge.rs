use embassy_net::{
    udp::{PacketMetadata, UdpSocket},
    IpAddress, IpEndpoint, Stack,
};
use embassy_time::Instant;

pub const BRIDGE_UDP_PORT: u16 = 42100;
const MAGIC: [u8; 2] = *b"NM";
const PKT_BEACON: u8 = 0x01;
const PKT_FRAME: u8 = 0x02;
const MAX_PEERS: usize = 8;
const PEER_TTL_MS: u64 = 90_000;

#[derive(Clone, Copy, Debug)]
struct BridgePeer {
    net_id: u16,
    endpoint: IpEndpoint,
    last_seen_ms: u64,
}

pub struct UdpBridge<'a> {
    socket: UdpSocket<'a>,
    local_net_id: u16,
    local_node_id: u8,
    peers: [Option<BridgePeer>; MAX_PEERS],
}

impl<'a> UdpBridge<'a> {
    pub fn new(
        stack: Stack<'a>,
        local_net_id: u16,
        local_node_id: u8,
        rx_meta: &'a mut [PacketMetadata],
        rx_buf: &'a mut [u8],
        tx_meta: &'a mut [PacketMetadata],
        tx_buf: &'a mut [u8],
    ) -> Result<Self, embassy_net::udp::BindError> {
        let mut socket = UdpSocket::new(stack, rx_meta, rx_buf, tx_meta, tx_buf);
        socket.bind(BRIDGE_UDP_PORT)?;
        Ok(Self {
            socket,
            local_net_id,
            local_node_id,
            peers: [None; MAX_PEERS],
        })
    }

    /// Broadcasts a `net_key`-signed discovery beacon on the local LAN so border nodes
    /// on other `net_id`s learn this node's IP automatically.
    pub async fn send_beacon<F>(&mut self, nonce: u32, mut sign_tag: F)
    where
        F: FnMut(&[u8]) -> [u8; 4],
    {
        let mut pkt = [0u8; 14];
        pkt[0..2].copy_from_slice(&MAGIC);
        pkt[2] = PKT_BEACON;
        pkt[3..5].copy_from_slice(&self.local_net_id.to_le_bytes());
        pkt[5] = self.local_node_id;
        pkt[6..10].copy_from_slice(&nonce.to_le_bytes());
        let tag = sign_tag(&pkt[..10]);
        pkt[10..14].copy_from_slice(&tag);

        let bcast = IpEndpoint::new(IpAddress::v4(255, 255, 255, 255), BRIDGE_UDP_PORT);
        let _ = self.socket.send_to(&pkt, bcast).await;
    }

    /// Forwards a raw NowMesh frame (received from local ESP-NOW) to discovered peer
    /// border nodes on other `net_id`s.
    pub async fn forward_to_peers(&mut self, frame: &[u8]) {
        if frame.len() > 250 {
            return;
        }
        let mut pkt = [0u8; 256];
        pkt[0..2].copy_from_slice(&MAGIC);
        pkt[2] = PKT_FRAME;
        pkt[3..5].copy_from_slice(&self.local_net_id.to_le_bytes());
        let total = 5 + frame.len();
        pkt[5..total].copy_from_slice(frame);

        let now = Instant::now().as_millis();
        for slot in &mut self.peers {
            if let Some(peer) = slot {
                if now.saturating_sub(peer.last_seen_ms) > PEER_TTL_MS {
                    *slot = None;
                    continue;
                }
                if peer.net_id != self.local_net_id {
                    let _ = self.socket.send_to(&pkt[..total], peer.endpoint).await;
                }
            }
        }
    }

    /// Waits for one inbound UDP packet. Updates the peer table on valid beacons, or
    /// copies an inbound cross-mesh frame into `out_frame` and returns `Some(len)`
    /// for injection into local ESP-NOW.
    pub async fn recv_from_peers<F>(&mut self, out_frame: &mut [u8], mut verify_tag: F) -> Option<usize>
    where
        F: FnMut(&[u8], [u8; 4]) -> bool,
    {
        let mut buf = [0u8; 256];
        let Ok((n, src)) = self.socket.recv_from(&mut buf).await else {
            return None;
        };
        if n < 5 || buf[0..2] != MAGIC {
            return None;
        }

        let sender_net_id = u16::from_le_bytes([buf[3], buf[4]]);
        if sender_net_id == self.local_net_id {
            return None; // Ignore our own subnet broadcast or same-mesh border nodes
        }

        match buf[2] {
            PKT_BEACON if n == 14 => {
                let mut tag = [0u8; 4];
                tag.copy_from_slice(&buf[10..14]);
                if verify_tag(&buf[..10], tag) {
                    self.upsert_peer(sender_net_id, src.endpoint);
                }
                None
            }
            PKT_FRAME if n > 5 => {
                let frame_len = n - 5;
                if frame_len <= out_frame.len() {
                    out_frame[..frame_len].copy_from_slice(&buf[5..n]);
                    Some(frame_len)
                } else {
                    None
                }
            }
            _ => None,
        }
    }

    fn upsert_peer(&mut self, net_id: u16, endpoint: IpEndpoint) {
        let now = Instant::now().as_millis();
        // Refresh existing peer entry if already known
        for slot in &mut self.peers {
            if let Some(peer) = slot {
                if peer.net_id == net_id && peer.endpoint == endpoint {
                    peer.last_seen_ms = now;
                    return;
                }
            }
        }
        // Otherwise insert into the first empty or expired slot
        for slot in &mut self.peers {
            let expired = slot
                .map(|p| now.saturating_sub(p.last_seen_ms) > PEER_TTL_MS)
                .unwrap_or(true);
            if expired {
                *slot = Some(BridgePeer {
                    net_id,
                    endpoint,
                    last_seen_ms: now,
                });
                return;
            }
        }
    }
}