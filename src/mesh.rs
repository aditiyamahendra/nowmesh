use crate::protocol::{MeshFrame, BROADCAST_NODE, DEFAULT_TTL};

const DEDUP_SLOTS: usize = 128;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RouteAction {
    Drop,
    LocalOnly,
    ForwardOnly(MeshFrame),
    LocalAndForward(MeshFrame),
}

pub struct MeshRouter {
    my_id: u8,
    net_id: u16,
    epoch: u8,
    can_relay: bool,
    seen: [u64; DEDUP_SLOTS],
    cursor: usize,
    tx_seq: u32,
    seen_nodes: [u8; 32],
}

impl MeshRouter {
    pub const fn new(my_id: u8, net_id: u16, epoch: u8, can_relay: bool) -> Self {
        let mut seen_nodes = [0u8; 32];
        // Reserve node IDs 0 and 255.
        seen_nodes[0] |= 1;
        seen_nodes[31] |= 0x80;
        seen_nodes[(my_id / 8) as usize] |= 1 << (my_id % 8);

        Self {
            my_id,
            net_id,
            epoch,
            can_relay,
            seen: [0; DEDUP_SLOTS],
            cursor: 0,
            tx_seq: 1,
            seen_nodes,
        }
    }

    pub fn node_id(&self) -> u8 {
        self.my_id
    }

    pub fn net_id(&self) -> u16 {
        self.net_id
    }

    #[allow(dead_code)]
    pub fn set_can_relay(&mut self, can_relay: bool) {
        self.can_relay = can_relay;
    }

    pub fn mark_node_seen(&mut self, id: u8) {
        self.seen_nodes[(id / 8) as usize] |= 1 << (id % 8);
    }

    pub fn is_node_seen(&self, id: u8) -> bool {
        (self.seen_nodes[(id / 8) as usize] & (1 << (id % 8))) != 0
    }

    /// Returns the lowest unused node ID, scanning `2..=254` before falling back to `1`.
    // shortcut: reserves ID 1 last to avoid colliding with an unreachable gateway; split sponsors can still collide on 2..=254.
    pub fn suggest_free_node_id(&self) -> Option<u8> {
        for id in 2u8..=254 {
            if !self.is_node_seen(id) {
                return Some(id);
            }
        }
        if !self.is_node_seen(1) {
            Some(1)
        } else {
            None
        }
    }

    /// Returns `Some((local_epoch, local_tx_seq))` when an incoming frame shares our
    /// `net_id` and `my_id` but cannot match a frame sent in this boot session.
    pub fn detect_id_conflict(&self, frame: &MeshFrame) -> Option<(u8, u32)> {
        if frame.net_id == self.net_id
            && frame.origin_id == self.my_id
            && (frame.epoch != self.epoch || frame.seq_num == 0 || frame.seq_num >= self.tx_seq)
        {
            Some((self.epoch, self.tx_seq))
        } else {
            None
        }
    }

    /// Builds an outbound frame stamped with this node's origin, boot epoch,
    /// and next monotonic sequence number, pre-caching it to ignore echoes.
    pub fn build_frame(
        &mut self,
        src_ep: u8,
        dst_node: u8,
        dst_ep: u8,
        payload: crate::protocol::Payload,
    ) -> MeshFrame {
        let seq = self.tx_seq;
        self.tx_seq = (self.tx_seq + 1) & 0x00FF_FFFF;
        if self.tx_seq == 0 {
            self.tx_seq = 1;
        }

        let frame = MeshFrame {
            net_id: self.net_id,
            origin_id: self.my_id,
            epoch: self.epoch,
            seq_num: seq,
            ttl: DEFAULT_TTL,
            src_node: self.my_id,
            src_ep,
            dst_node,
            dst_ep,
            payload,
        };

        self.record_seen(frame.dedup_key());
        frame
    }

    fn is_seen(&self, key: u64) -> bool {
        key != 0 && self.seen.contains(&key)
    }

    fn record_seen(&mut self, key: u64) {
        self.seen[self.cursor] = key;
        self.cursor = (self.cursor + 1) % DEDUP_SLOTS;
    }

    /// Evaluates a verified incoming RF frame and determines local delivery and 1x forwarding.
    pub fn process_incoming(&mut self, mut frame: MeshFrame) -> RouteAction {
        if frame.net_id != self.net_id || frame.origin_id == self.my_id {
            return RouteAction::Drop;
        }

        self.mark_node_seen(frame.origin_id);

        let key = frame.dedup_key();
        if self.is_seen(key) {
            return RouteAction::Drop;
        }
        self.record_seen(key);

        let is_broadcast = frame.dst_node == BROADCAST_NODE;
        let is_for_me = is_broadcast || frame.dst_node == self.my_id;
        let can_forward = self.can_relay && frame.ttl > 1 && (is_broadcast || frame.dst_node != self.my_id);

        if can_forward {
            frame.ttl -= 1;
        }

        match (is_for_me, can_forward) {
            (true, true) => RouteAction::LocalAndForward(frame),
            (true, false) => RouteAction::LocalOnly,
            (false, true) => RouteAction::ForwardOnly(frame),
            (false, false) => RouteAction::Drop,
        }
    }

    /// Ingests a frame arriving from another `net_id` over `UdpBridge`, translating
    /// its `net_id` into the local mesh and deduplicating to prevent cross-mesh loops.
    pub fn ingest_bridged(&mut self, mut frame: MeshFrame) -> RouteAction {
        if frame.net_id == self.net_id {
            return RouteAction::Drop;
        }

        self.mark_node_seen(frame.origin_id);

        let key = frame.dedup_key();
        if self.is_seen(key) {
            return RouteAction::Drop;
        }
        self.record_seen(key);

        frame.net_id = self.net_id;
        let is_broadcast = frame.dst_node == BROADCAST_NODE;
        let is_for_me = is_broadcast || frame.dst_node == self.my_id;
        let can_forward = self.can_relay && frame.ttl > 1 && (is_broadcast || frame.dst_node != self.my_id);

        if can_forward {
            frame.ttl -= 1;
        }

        match (is_for_me, can_forward) {
            (true, true) => RouteAction::LocalAndForward(frame),
            (true, false) => RouteAction::LocalOnly,
            (false, true) => RouteAction::ForwardOnly(frame),
            (false, false) => RouteAction::Drop,
        }
    }
}