pub mod power_meter;

use embassy_time::{Duration, Instant};
use esp_hal::gpio::{AnyPin, Input, Level, Output};
use esp_hal::peripherals::UART1;
use esp_hal::uart::{Config as UartConfig, Uart};
use heapless::Vec;

use crate::config::{EndpointProfile, LedMode, NodeConfig, MAX_ENDPOINTS};
use crate::endpoints::power_meter::{PowerMeterRunner, POWER_CMD_CH};
use crate::portal_trigger::SwitchTrigger;
use crate::protocol::{Gesture, Payload, BROADCAST_NODE};
use crate::pzem::{PowerReading, PzemDriver};
use crate::PORTAL_REQ_CH;

const DEBOUNCE_MS: u64 = 35;
const ROCKER_DEBOUNCE_MS: u64 = 45;
const DOUBLE_CLICK_MS: u64 = 380;
const LONG_PRESS_MS: u64 = 1000;

pub struct OutboundCommand {
    pub src_ep: u8,
    pub dst_node: u8,
    pub dst_ep: u8,
    pub payload: Payload,
}

#[derive(Default)]
struct ButtonTracker {
    stable_pressed: bool,
    raw_last: bool,
    last_edge: Option<Instant>,
    press_start: Option<Instant>,
    long_fired: bool,
    pending_single: bool,
    last_release: Option<Instant>,
    remote_is_on: bool,
}

#[derive(Default)]
struct RockerTracker {
    initialized: bool,
    stable_closed: bool,
    raw_last: bool,
    last_edge: Option<Instant>,
}

#[derive(Default)]
struct RelayTracker {
    is_on: bool,
    pulse_deadline: Option<Instant>,
}

pub struct EndpointSlot<'d> {
    pub profile: EndpointProfile,
    input: Option<Input<'d>>,
    output: Option<Output<'d>>,
    btn: ButtonTracker,
    rocker: RockerTracker,
    relay: RelayTracker,
    last_power: Option<PowerReading>,
    portal_trigger: Option<SwitchTrigger>,
}

impl<'d> EndpointSlot<'d> {
    pub fn empty() -> Self {
        Self {
            profile: EndpointProfile::Unused,
            input: None,
            output: None,
            btn: ButtonTracker::default(),
            rocker: RockerTracker::default(),
            relay: RelayTracker::default(),
            last_power: None,
            portal_trigger: None,
        }
    }

    pub fn init_momentary(
        profile: EndpointProfile,
        input: Input<'d>,
        mut output: Option<Output<'d>>,
        led_mode: LedMode,
    ) -> Self {
        if let Some(out) = output.as_mut() {
            let initial_led = match led_mode {
                LedMode::FollowState => Level::Low,
                LedMode::NightLocator => Level::High,
            };
            out.set_level(initial_led);
        }

        let initial_high = input.is_high();

        Self {
            profile,
            input: Some(input),
            output,
            btn: ButtonTracker::default(),
            rocker: RockerTracker::default(),
            relay: RelayTracker::default(),
            last_power: None,
            portal_trigger: Some(SwitchTrigger::new(true, true, initial_high)),
        }
    }

    pub fn init_rocker(profile: EndpointProfile, input: Input<'d>) -> Self {
        let initial_high = input.is_high();

        Self {
            profile,
            input: Some(input),
            output: None,
            btn: ButtonTracker::default(),
            rocker: RockerTracker::default(),
            relay: RelayTracker::default(),
            last_power: None,
            portal_trigger: Some(SwitchTrigger::new(false, true, initial_high)),
        }
    }

    pub fn init_binary_out(
        profile: EndpointProfile,
        mut output: Output<'d>,
        active_low: bool,
        initial_on: bool,
    ) -> Self {
        Self::apply_relay_level(&mut output, active_low, initial_on);
        Self {
            profile,
            input: None,
            output: Some(output),
            btn: ButtonTracker::default(),
            rocker: RockerTracker::default(),
            relay: RelayTracker {
                is_on: initial_on,
                pulse_deadline: None,
            },
            last_power: None,
            portal_trigger: None,
        }
    }

    pub fn init_power_meter(profile: EndpointProfile) -> Self {
        Self {
            profile,
            input: None,
            output: None,
            btn: ButtonTracker::default(),
            rocker: RockerTracker::default(),
            relay: RelayTracker::default(),
            last_power: None,
            portal_trigger: None,
        }
    }

    fn apply_relay_level(out: &mut Output<'d>, active_low: bool, on: bool) {
        let level = match (on, active_low) {
            (true, true) | (false, false) => Level::Low,
            (false, true) | (true, false) => Level::High,
        };
        out.set_level(level);
    }

    fn sync_led(&mut self) {
        if let (
            EndpointProfile::MomentaryInput { led_mode, .. },
            Some(out),
        ) = (self.profile, self.output.as_mut())
        {
            let led_on = match led_mode {
                LedMode::FollowState => self.btn.remote_is_on,
                LedMode::NightLocator => !self.btn.remote_is_on,
            };
            out.set_level(if led_on { Level::High } else { Level::Low });
        }
    }
}

pub struct EndpointEngine<'d> {
    pub slots: [EndpointSlot<'d>; MAX_ENDPOINTS],
    pub power_meter: Option<PowerMeterRunner<'d>>,
}

impl<'d> EndpointEngine<'d> {
    /// Polls momentary inputs, double-press timeouts, relay pulse timers, and async power reports.
    pub fn poll(&mut self, now: Instant, out_cmds: &mut Vec<OutboundCommand, 16>) {
        while let Ok(cmd) = POWER_CMD_CH.try_receive() {
            if let Payload::PowerReport(reading) = cmd.payload {
                let idx = cmd.src_ep.saturating_sub(1) as usize;
                if idx < MAX_ENDPOINTS {
                    self.slots[idx].last_power = Some(reading);
                }
            }
            let _ = out_cmds.push(cmd);
        }

        for idx in 0..MAX_ENDPOINTS {
            let ep_num = (idx + 1) as u8;
            let slot = &mut self.slots[idx];

            match slot.profile {
                EndpointProfile::Unused | EndpointProfile::PowerMeter { .. } => {}

                EndpointProfile::MomentaryInput {
                    target_node,
                    target_ep,
                    double_press_scene,
                    ..
                } => {
                    let Some(input) = slot.input.as_ref() else {
                        continue;
                    };
                    if let Some(pt) = slot.portal_trigger.as_mut() {
                        if pt.update(input.is_high()) {
                            let _ = PORTAL_REQ_CH.try_send(());
                            continue;
                        }
                    }
                    let raw_pressed = input.is_low();

                    if raw_pressed != slot.btn.raw_last {
                        slot.btn.raw_last = raw_pressed;
                        slot.btn.last_edge = Some(now);
                    }

                    if let Some(edge) = slot.btn.last_edge {
                        if now.duration_since(edge) >= Duration::from_millis(DEBOUNCE_MS)
                            && raw_pressed != slot.btn.stable_pressed
                        {
                            slot.btn.stable_pressed = raw_pressed;

                            if raw_pressed {
                                slot.btn.press_start = Some(now);
                                slot.btn.long_fired = false;
                            } else if !slot.btn.long_fired {
                                if slot.btn.pending_single {
                                    // Second click within window -> Double press
                                    slot.btn.pending_single = false;
                                    slot.btn.last_release = None;

                                    if double_press_scene > 0 {
                                        let _ = out_cmds.push(OutboundCommand {
                                            src_ep: ep_num,
                                            dst_node: BROADCAST_NODE,
                                            dst_ep: 0xFF,
                                            payload: Payload::Scene(double_press_scene),
                                        });
                                    }
                                    // Always emit ButtonEvent(Double) so Home Assistant receives it
                                    if target_node > 0 {
                                        let _ = out_cmds.push(OutboundCommand {
                                            src_ep: ep_num,
                                            dst_node: target_node,
                                            dst_ep: target_ep,
                                            payload: Payload::ButtonEvent(Gesture::Double),
                                        });
                                    }
                                } else {
                                    // Always wait briefly for a second click (even when double_press_scene == 0)
                                    slot.btn.pending_single = true;
                                    slot.btn.last_release = Some(now);
                                }
                            }
                        }
                    }

                    // Long-press check while held down
                    if slot.btn.stable_pressed && !slot.btn.long_fired {
                        if let Some(start) = slot.btn.press_start {
                            if now.duration_since(start) >= Duration::from_millis(LONG_PRESS_MS) {
                                slot.btn.long_fired = true;
                                slot.btn.pending_single = false;
                                slot.btn.last_release = None;
                                if target_node > 0 {
                                    let _ = out_cmds.push(OutboundCommand {
                                        src_ep: ep_num,
                                        dst_node: target_node,
                                        dst_ep: target_ep,
                                        payload: Payload::ButtonEvent(Gesture::Long),
                                    });
                                }
                            }
                        }
                    }

                    // Flush delayed single press if double-click window expired
                    if slot.btn.pending_single && !slot.btn.stable_pressed {
                        if let Some(rel) = slot.btn.last_release {
                            if now.duration_since(rel) >= Duration::from_millis(DOUBLE_CLICK_MS) {
                                slot.btn.pending_single = false;
                                slot.btn.last_release = None;
                                if target_node > 0 {
                                    let _ = out_cmds.push(OutboundCommand {
                                        src_ep: ep_num,
                                        dst_node: target_node,
                                        dst_ep: target_ep,
                                        payload: Payload::Toggle,
                                    });
                                }
                            }
                        }
                    }
                }

                EndpointProfile::RockerInput {
                    target_node,
                    target_ep,
                    ..
                } => {
                    let Some(input) = slot.input.as_ref() else {
                        continue;
                    };
                    if let Some(pt) = slot.portal_trigger.as_mut() {
                        if pt.update(input.is_high()) {
                            let _ = PORTAL_REQ_CH.try_send(());
                            continue;
                        }
                    }
                    let raw_closed = input.is_low();

                    // Capture initial switch position on first poll without firing a toggle
                    if !slot.rocker.initialized {
                        slot.rocker.initialized = true;
                        slot.rocker.stable_closed = raw_closed;
                        slot.rocker.raw_last = raw_closed;
                        slot.rocker.last_edge = None;
                        continue;
                    }

                    if raw_closed != slot.rocker.raw_last {
                        slot.rocker.raw_last = raw_closed;
                        slot.rocker.last_edge = Some(now);
                    }

                    if let Some(edge) = slot.rocker.last_edge {
                        if now.duration_since(edge) >= Duration::from_millis(ROCKER_DEBOUNCE_MS)
                            && raw_closed != slot.rocker.stable_closed
                        {
                            slot.rocker.stable_closed = raw_closed;
                            slot.rocker.last_edge = None;

                            let _ = out_cmds.push(OutboundCommand {
                                src_ep: ep_num,
                                dst_node: BROADCAST_NODE,
                                dst_ep: 0xFF,
                                payload: Payload::ButtonEvent(Gesture::Single),
                            });

                            if target_node > 0 && target_ep > 0 {
                                let _ = out_cmds.push(OutboundCommand {
                                    src_ep: ep_num,
                                    dst_node: target_node,
                                    dst_ep: target_ep,
                                    payload: Payload::Toggle,
                                });
                            }
                        }
                    }
                }

                EndpointProfile::BinaryOutput { active_low, .. } => {
                    if let Some(deadline) = slot.relay.pulse_deadline {
                        if now >= deadline {
                            slot.relay.pulse_deadline = None;
                            slot.relay.is_on = false;
                            crate::ha_mqtt::set_relay_state(ep_num, false);
                            if let Some(out) = slot.output.as_mut() {
                                EndpointSlot::apply_relay_level(out, active_low, false);
                            }
                            let _ = out_cmds.push(OutboundCommand {
                                src_ep: ep_num,
                                dst_node: BROADCAST_NODE,
                                dst_ep: 0xFF,
                                payload: Payload::StateReport {
                                    on: false,
                                    level: 0,
                                },
                            });
                        }
                    }
                }
            }
        }
    }

    /// Applies an incoming mesh payload to matching local endpoints.
    pub fn handle_incoming(
        &mut self,
        src_node: u8,
        src_ep: u8,
        dst_ep: u8,
        payload: Payload,
        now: Instant,
        out_cmds: &mut Vec<OutboundCommand, 16>,
    ) {
        for idx in 0..MAX_ENDPOINTS {
            let ep_num = (idx + 1) as u8;
            let slot = &mut self.slots[idx];

            match slot.profile {
                EndpointProfile::Unused | EndpointProfile::RockerInput { .. } => {}

                EndpointProfile::MomentaryInput {
                    target_node,
                    target_ep,
                    ..
                } => {
                    // Sync indicator LED whenever our mapped actuator reports its state
                    if let Payload::StateReport { on, .. } = payload {
                        if src_node == target_node && src_ep == target_ep {
                            slot.btn.remote_is_on = on;
                            slot.sync_led();
                        }
                    }
                }

                EndpointProfile::BinaryOutput {
                    active_low,
                    pulse_ms,
                    ..
                } => {
                    let addressed = dst_ep == 0xFF || dst_ep == ep_num;
                    if !addressed {
                        continue;
                    }

                    let mut state_changed = false;
                    match payload {
                        Payload::Toggle => {
                            slot.relay.is_on = !slot.relay.is_on;
                            state_changed = true;
                        }
                        Payload::SetBinary(on) => {
                            if slot.relay.is_on != on {
                                slot.relay.is_on = on;
                                state_changed = true;
                            }
                        }
                        Payload::PulseMs(ms) => {
                            let dur = if ms > 0 { ms } else { pulse_ms.max(400) };
                            slot.relay.is_on = true;
                            slot.relay.pulse_deadline =
                                Some(now + Duration::from_millis(dur as u64));
                            state_changed = true;
                        }
                        Payload::Scene(scene_id) => {
                            // Scene 1 = All Off
                            if scene_id == 1 && slot.relay.is_on {
                                slot.relay.is_on = false;
                                state_changed = true;
                            }
                        }
                        Payload::StateQuery => {
                            let _ = out_cmds.push(OutboundCommand {
                                src_ep: ep_num,
                                dst_node: src_node,
                                dst_ep: src_ep,
                                payload: Payload::StateReport {
                                    on: slot.relay.is_on,
                                    level: if slot.relay.is_on { 100 } else { 0 },
                                },
                            });
                        }
                        _ => {}
                    }

                    if state_changed {
                        if slot.relay.is_on && pulse_ms > 0 && slot.relay.pulse_deadline.is_none() {
                            slot.relay.pulse_deadline =
                                Some(now + Duration::from_millis(pulse_ms as u64));
                        }
                        if let Some(out) = slot.output.as_mut() {
                            EndpointSlot::apply_relay_level(out, active_low, slot.relay.is_on);
                        }
                        crate::ha_mqtt::set_relay_state(ep_num, slot.relay.is_on);
                        let _ = out_cmds.push(OutboundCommand {
                            src_ep: ep_num,
                            dst_node: BROADCAST_NODE,
                            dst_ep: 0xFF,
                            payload: Payload::StateReport {
                                on: slot.relay.is_on,
                                level: if slot.relay.is_on { 100 } else { 0 },
                            },
                        });
                    }
                }

                EndpointProfile::PowerMeter { .. } => {
                    let addressed = dst_ep == 0xFF || dst_ep == ep_num;
                    if addressed && matches!(payload, Payload::StateQuery) {
                        if let Some(reading) = slot.last_power {
                            let _ = out_cmds.push(OutboundCommand {
                                src_ep: ep_num,
                                dst_node: src_node,
                                dst_ep: src_ep,
                                payload: Payload::PowerReport(reading),
                            });
                        }
                    }
                }
            }
        }
    }

    /// Emits initial StateQuery frames on boot so Wall Controller LEDs sync immediately.
    pub fn queue_boot_queries(&self, out_cmds: &mut Vec<OutboundCommand, 16>) {
        for idx in 0..MAX_ENDPOINTS {
            if let EndpointProfile::MomentaryInput {
                target_node,
                target_ep,
                ..
            } = self.slots[idx].profile
            {
                if target_node > 0 && target_ep > 0 {
                    let _ = out_cmds.push(OutboundCommand {
                        src_ep: (idx + 1) as u8,
                        dst_node: target_node,
                        dst_ep: target_ep,
                        payload: Payload::StateQuery,
                    });
                }
            }
        }
    }
}

/// Builds the runtime endpoint table from stored `NodeConfig` and GPIO peripherals.
pub fn build_endpoints<'d>(
    cfg: &NodeConfig,
    mut pins: [Option<AnyPin<'d>>; 22],
    mut uart1: Option<UART1<'d>>,
    saved_relay_mask: u8,
) -> EndpointEngine<'d> {
    use esp_hal::gpio::{InputConfig, OutputConfig, Pull};

    let mut slots = [
        EndpointSlot::empty(),
        EndpointSlot::empty(),
        EndpointSlot::empty(),
        EndpointSlot::empty(),
        EndpointSlot::empty(),
        EndpointSlot::empty(),
        EndpointSlot::empty(),
        EndpointSlot::empty(),
    ];
    let mut power_meter: Option<PowerMeterRunner<'d>> = None;

    for (idx, profile) in cfg.endpoints.iter().copied().enumerate() {
        let ep_num = (idx + 1) as u8;
        match profile {
            EndpointProfile::Unused => {}
            EndpointProfile::MomentaryInput {
                button_gpio,
                led_gpio,
                led_mode,
                ..
            } => {
                if let Some(bp) = pins.get_mut(button_gpio as usize).and_then(Option::take) {
                    let input = Input::new(bp, InputConfig::default().with_pull(Pull::Up));
                    let output = pins
                        .get_mut(led_gpio as usize)
                        .and_then(Option::take)
                        .map(|lp| Output::new(lp, Level::Low, OutputConfig::default()));
                    slots[idx] = EndpointSlot::init_momentary(profile, input, output, led_mode);
                }
            }
            EndpointProfile::RockerInput { switch_gpio, .. } => {
                if let Some(sp) = pins.get_mut(switch_gpio as usize).and_then(Option::take) {
                    let input = Input::new(sp, InputConfig::default().with_pull(Pull::Up));
                    slots[idx] = EndpointSlot::init_rocker(profile, input);
                }
            }
            EndpointProfile::BinaryOutput {
                relay_gpio,
                active_low,
                restore_mode,
                pulse_ms,
            } => {
                if let Some(rp) = pins.get_mut(relay_gpio as usize).and_then(Option::take) {
                    let initial_on = match restore_mode {
                        crate::config::RestoreMode::AlwaysOn => true,
                        crate::config::RestoreMode::AlwaysOff => false,
                        crate::config::RestoreMode::RestoreLast => {
                            pulse_ms == 0 && (saved_relay_mask & (1u8 << idx)) != 0
                        }
                    };
                    let initial_level = match (initial_on, active_low) {
                        (true, true) | (false, false) => Level::Low,
                        (false, true) | (true, false) => Level::High,
                    };
                    let output = Output::new(rp, initial_level, OutputConfig::default());
                    slots[idx] =
                        EndpointSlot::init_binary_out(profile, output, active_low, initial_on);
                    crate::ha_mqtt::set_relay_state(ep_num, initial_on);
                }
            }
            EndpointProfile::PowerMeter {
                tx_gpio,
                rx_gpio,
                modbus_addr,
            } => {
                let tx_pin = pins.get_mut(tx_gpio as usize).and_then(Option::take);
                let rx_pin = pins.get_mut(rx_gpio as usize).and_then(Option::take);
                if let (Some(u1), Some(tx), Some(rx)) = (uart1.take(), tx_pin, rx_pin) {
                    let uart_cfg = UartConfig::default().with_baudrate(9600);
                    if let Ok(uart) = Uart::new(u1, uart_cfg) {
                        let async_uart = uart.with_tx(tx).with_rx(rx).into_async();
                        slots[idx] = EndpointSlot::init_power_meter(profile);
                        power_meter = Some(PowerMeterRunner {
                            ep_num,
                            driver: PzemDriver::new(async_uart, modbus_addr),
                            heartbeat_ms: (cfg.heartbeat_sec as u64) * 1000,
                        });
                    }
                }
            }
        }
    }

    EndpointEngine { slots, power_meter }
}