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
}

impl MeshRouter {
    pub const fn new(my_id: u8, net_id: u16, epoch: u8, can_relay: bool) -> Self {
        Self {
            my_id,
            net_id,
            epoch,
            can_relay,
            seen: [0; DEDUP_SLOTS],
            cursor: 0,
            tx_seq: 1,
        }
    }

    pub fn node_id(&self) -> u8 {
        self.my_id
    }

    #[allow(dead_code)]
    pub fn set_can_relay(&mut self, can_relay: bool) {
        self.can_relay = can_relay;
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