use embedded_storage::nor_flash::NorFlash;
use embedded_storage::ReadStorage;

/// Dedicated 4 KB `state` partition immediately after `ota_1` in `partitions.csv`.
pub const STATE_PARTITION_OFFSET: u32 = 0x3F0000;
pub const STATE_SECTOR_SIZE: usize = 4096;
/// Matches ESP32-C3 `FlashStorage::WRITE_SIZE` (4 bytes) so each append needs no read-modify-write.
pub const STATE_SLOT_SIZE: usize = 4;
const STATE_SLOTS: usize = STATE_SECTOR_SIZE / STATE_SLOT_SIZE;
const READ_CHUNK_SIZE: usize = 256;

const SLOT_TAG_HEAD: u8 = 0xA5;
const SLOT_TAG_TAIL: u8 = 0x5A;

pub const fn encode_slot(mask: u8) -> [u8; STATE_SLOT_SIZE] {
    [SLOT_TAG_HEAD, mask, !mask, SLOT_TAG_TAIL]
}

pub const fn decode_slot(slot: [u8; STATE_SLOT_SIZE]) -> Option<u8> {
    if slot[0] == SLOT_TAG_HEAD && slot[3] == SLOT_TAG_TAIL && slot[1] == !slot[2] {
        Some(slot[1])
    } else {
        None
    }
}

/// Append-only wear-leveled journal storing the 8-bit relay state mask across reboots.
#[derive(Clone, Copy, Debug)]
pub struct RelayStateJournal {
    last_mask: u8,
    next_slot: usize,
}

impl RelayStateJournal {
    /// Scans the 4 KB sector in 256 B chunks to recover the newest valid mask and next erased slot.
    pub fn load<S: ReadStorage>(flash: &mut S) -> Self {
        let mut last_mask = 0u8;
        let mut last_non_ff: Option<usize> = None;
        let mut buf = [0u8; READ_CHUNK_SIZE];

        let mut byte_off = 0usize;
        while byte_off < STATE_SECTOR_SIZE {
            if flash
                .read(STATE_PARTITION_OFFSET + byte_off as u32, &mut buf)
                .is_err()
            {
                // Force an erase on the next write rather than writing to an unknown offset.
                return Self {
                    last_mask: 0,
                    next_slot: STATE_SLOTS,
                };
            }
            for (j, chunk) in buf.chunks_exact(STATE_SLOT_SIZE).enumerate() {
                let slot = [chunk[0], chunk[1], chunk[2], chunk[3]];
                let idx = (byte_off / STATE_SLOT_SIZE) + j;
                if slot != [0xFF; STATE_SLOT_SIZE] {
                    // Advance past torn/garbage slots instead of rewriting non-erased bytes.
                    last_non_ff = Some(idx);
                    if let Some(m) = decode_slot(slot) {
                        last_mask = m;
                    }
                }
            }
            byte_off += READ_CHUNK_SIZE;
        }

        Self {
            last_mask,
            next_slot: last_non_ff.map_or(0, |i| i + 1),
        }
    }

    pub const fn last_mask(&self) -> u8 {
        self.last_mask
    }

    /// Appends `mask` when changed; erases the 4 KB sector only when all 1024 slots are used.
    /// Returns `Ok(true)` if flash was written, `Ok(false)` if unchanged.
    pub fn save<S: NorFlash>(&mut self, flash: &mut S, mask: u8) -> Result<bool, ()> {
        if mask == self.last_mask {
            return Ok(false);
        }
        if self.next_slot >= STATE_SLOTS {
            flash
                .erase(
                    STATE_PARTITION_OFFSET,
                    STATE_PARTITION_OFFSET + STATE_SECTOR_SIZE as u32,
                )
                .map_err(|_| ())?;
            self.next_slot = 0;
        }
        let slot = encode_slot(mask);
        let off = STATE_PARTITION_OFFSET + (self.next_slot * STATE_SLOT_SIZE) as u32;
        if flash.write(off, &slot).is_err() {
            // Require a clean erase on retry so we never write over a partially written slot.
            self.next_slot = STATE_SLOTS;
            return Err(());
        }
        self.next_slot += 1;
        self.last_mask = mask;
        Ok(true)
    }
}
