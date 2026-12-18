use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_sync::channel::Channel;
use embassy_time::{Duration, Instant, Timer};
use esp_hal::uart::Uart;
use esp_hal::Async;
use log::{info, warn};

use crate::endpoints::OutboundCommand;
use crate::protocol::{Payload, BROADCAST_NODE};
use crate::pzem::{PowerReading, PzemDriver};

pub static POWER_CMD_CH: Channel<CriticalSectionRawMutex, OutboundCommand, 4> = Channel::new();

pub struct PowerMeterRunner<'d> {
    pub ep_num: u8,
    pub driver: PzemDriver<Uart<'d, Async>>,
    pub heartbeat_ms: u64,
}

#[embassy_executor::task]
pub async fn power_meter_task(mut runner: PowerMeterRunner<'static>) {
    let mut last_reported: Option<PowerReading> = None;
    let mut last_report_at = Instant::now();
    let mut consecutive_errs: u8 = 0;

    info!(
        "PZEM-004T PowerMeter active on EP{} (heartbeat={}s)",
        runner.ep_num,
        runner.heartbeat_ms / 1000
    );

    loop {
        match runner.driver.read().await {
            Ok(reading) => {
                if consecutive_errs > 0 {
                    info!("PZEM-004T on EP{} recovered", runner.ep_num);
                    consecutive_errs = 0;
                }

                let now = Instant::now();
                let elapsed_ms = now.duration_since(last_report_at).as_millis();
                let should_send = match last_reported {
                    None => true, // Always publish initial reading right after boot
                    Some(prev) => reading.should_report(&prev, elapsed_ms, runner.heartbeat_ms),
                };

                if should_send {
                    last_reported = Some(reading);
                    last_report_at = now;
                    let _ = POWER_CMD_CH.try_send(OutboundCommand {
                        src_ep: runner.ep_num,
                        dst_node: BROADCAST_NODE,
                        dst_ep: 0xFF,
                        payload: Payload::PowerReport(reading),
                    });
                }
            }
            Err(e) => {
                consecutive_errs = consecutive_errs.saturating_add(1);
                if consecutive_errs == 1 || consecutive_errs % 30 == 0 {
                    warn!("PZEM-004T read error on EP{}: {:?}", runner.ep_num, e);
                }
            }
        }

        Timer::after(Duration::from_secs(1)).await;
    }
}