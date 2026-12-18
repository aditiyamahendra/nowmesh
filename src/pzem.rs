use embassy_time::{with_timeout, Duration};
use embedded_io_async::{Read, Write};

/// Default Modbus slave address for a single PZEM-004T v4.0 on the UART bus.
pub const DEFAULT_PZEM_ADDR: u8 = 0x01;

/// All 6 electrical metrics read from a PZEM-004T v4.0, packed into 17 bytes on the wire.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PowerReading {
    /// Tenths of a Volt (e.g., 2205 = 220.5 V)
    pub deci_volts: u16,
    /// Milliamps (e.g., 1520 = 1.520 A)
    pub milli_amps: u32,
    /// Tenths of a Watt (e.g., 3352 = 335.2 W)
    pub deci_watts: u32,
    /// Cumulative energy in Watt-hours (e.g., 1450 = 1.450 kWh)
    pub watt_hours: u32,
    /// Tenths of a Hertz (e.g., 500 = 50.0 Hz)
    pub deci_hz: u16,
    /// Power factor percentage 0..=100 (e.g., 98 = 0.98)
    pub pf_percent: u8,
}

impl PowerReading {
    pub const WIRE_LEN: usize = 17;

    pub fn to_bytes(&self) -> [u8; Self::WIRE_LEN] {
        let mut out = [0u8; Self::WIRE_LEN];
        out[0..2].copy_from_slice(&self.deci_volts.to_le_bytes());
        out[2..6].copy_from_slice(&self.milli_amps.to_le_bytes());
        out[6..10].copy_from_slice(&self.deci_watts.to_le_bytes());
        out[10..14].copy_from_slice(&self.watt_hours.to_le_bytes());
        out[14..16].copy_from_slice(&self.deci_hz.to_le_bytes());
        out[16] = self.pf_percent;
        out
    }

    pub fn from_bytes(buf: &[u8]) -> Option<Self> {
        if buf.len() < Self::WIRE_LEN {
            return None;
        }
        Some(Self {
            deci_volts: u16::from_le_bytes([buf[0], buf[1]]),
            milli_amps: u32::from_le_bytes([buf[2], buf[3], buf[4], buf[5]]),
            deci_watts: u32::from_le_bytes([buf[6], buf[7], buf[8], buf[9]]),
            watt_hours: u32::from_le_bytes([buf[10], buf[11], buf[12], buf[13]]),
            deci_hz: u16::from_le_bytes([buf[14], buf[15]]),
            pf_percent: buf[16],
        })
    }

    /// Report-by-exception filter: triggers if power changes by >= 5.0 W or >= 2%,
    /// if cumulative Wh increments, or when `heartbeat_ms` elapses (0 disables heartbeat).
    pub fn should_report(&self, prev: &Self, elapsed_ms: u64, heartbeat_ms: u64) -> bool {
        if heartbeat_ms > 0 && elapsed_ms >= heartbeat_ms {
            return true;
        }
        if self.watt_hours != prev.watt_hours {
            return true;
        }
        let diff_deci_w = self.deci_watts.abs_diff(prev.deci_watts);
        if diff_deci_w >= 50 {
            return true;
        }
        if prev.deci_watts > 0 && diff_deci_w.saturating_mul(50) >= prev.deci_watts {
            return true;
        }
        false
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PzemError {
    Timeout,
    UartIo,
    BadHeader,
    BadCrc,
}

pub struct PzemDriver<U> {
    uart: U,
    addr: u8,
}

impl<U: Read + Write> PzemDriver<U> {
    pub fn new(uart: U, addr: u8) -> Self {
        Self { uart, addr }
    }

    /// Reads all 10 input registers (`0x0000..=0x0009`) via Modbus function `0x04`.
    pub async fn read(&mut self) -> Result<PowerReading, PzemError> {
        let mut req = [self.addr, 0x04, 0x00, 0x00, 0x00, 0x0A, 0x00, 0x00];
        let crc = modbus_crc16(&req[..6]);
        req[6..8].copy_from_slice(&crc.to_le_bytes());

        with_timeout(Duration::from_millis(100), self.uart.write_all(&req))
            .await
            .map_err(|_| PzemError::Timeout)?
            .map_err(|_| PzemError::UartIo)?;

        let mut resp = [0u8; 25];
        with_timeout(Duration::from_millis(150), self.read_exact(&mut resp))
            .await
            .map_err(|_| PzemError::Timeout)??;

        if resp[0] != self.addr || resp[1] != 0x04 || resp[2] != 20 {
            return Err(PzemError::BadHeader);
        }

        let expected_crc = u16::from_le_bytes([resp[23], resp[24]]);
        if modbus_crc16(&resp[..23]) != expected_crc {
            return Err(PzemError::BadCrc);
        }

        let reg = |idx: usize| -> u16 {
            let off = 3 + idx * 2;
            u16::from_be_bytes([resp[off], resp[off + 1]])
        };

        // Peacefair PZEM-004T stores 32-bit values low-word first (reg[N] | reg[N+1] << 16)
        let deci_volts = reg(0);
        let milli_amps = (reg(1) as u32) | ((reg(2) as u32) << 16);
        let deci_watts = (reg(3) as u32) | ((reg(4) as u32) << 16);
        let watt_hours = (reg(5) as u32) | ((reg(6) as u32) << 16);
        let deci_hz = reg(7);
        let pf_percent = reg(8).min(100) as u8;

        Ok(PowerReading {
            deci_volts,
            milli_amps,
            deci_watts,
            watt_hours,
            deci_hz,
            pf_percent,
        })
    }

    /// Resets the PZEM-004T cumulative energy counter (`Wh`) to zero.
    #[allow(dead_code)]
    pub async fn reset_energy(&mut self) -> Result<(), PzemError> {
        let mut cmd = [self.addr, 0x42, 0x00, 0x00];
        let crc = modbus_crc16(&cmd[..2]);
        cmd[2..4].copy_from_slice(&crc.to_le_bytes());

        with_timeout(Duration::from_millis(100), self.uart.write_all(&cmd))
            .await
            .map_err(|_| PzemError::Timeout)?
            .map_err(|_| PzemError::UartIo)?;

        let mut ack = [0u8; 4];
        with_timeout(Duration::from_millis(150), self.read_exact(&mut ack))
            .await
            .map_err(|_| PzemError::Timeout)??;

        if ack != cmd {
            return Err(PzemError::BadHeader);
        }
        Ok(())
    }

    async fn read_exact(&mut self, buf: &mut [u8]) -> Result<(), PzemError> {
        let mut pos = 0;
        while pos < buf.len() {
            match self.uart.read(&mut buf[pos..]).await {
                Ok(0) | Err(_) => return Err(PzemError::UartIo),
                Ok(n) => pos += n,
            }
        }
        Ok(())
    }
}

fn modbus_crc16(data: &[u8]) -> u16 {
    let mut crc: u16 = 0xFFFF;
    for &byte in data {
        crc ^= byte as u16;
        for _ in 0..8 {
            if (crc & 0x0001) != 0 {
                crc = (crc >> 1) ^ 0xA001;
            } else {
                crc >>= 1;
            }
        }
    }
    crc
}