#![allow(dead_code)]

use embassy_time::{Duration, Instant};

/// Number of rapid debounced transitions (e.g., ON->OFF->ON->OFF->ON = 5)
pub const TOGGLE_COUNT_TARGET: u8 = 5;
/// Window in which all 5 toggles must occur
pub const TOGGLE_WINDOW: Duration = Duration::from_secs(3);
/// Contact debounce filter per endpoint
pub const DEBOUNCE_DURATION: Duration = Duration::from_millis(40);
/// Continuous hold time for momentary buttons and onboard BOOT (GPIO9)
pub const HOLD_DURATION: Duration = Duration::from_secs(5);
/// Number of fast power-cycles before entering portal mode
pub const POWER_CYCLE_TARGET: u8 = 3;
/// Time the node must stay powered on before the boot counter resets to 0
pub const POWER_CYCLE_CLEAR_DELAY: Duration = Duration::from_secs(3);

/// Tracks portal-entry triggers for a single Switch / Button / BOOT pin.
#[derive(Clone, Copy)]
pub struct SwitchTrigger {
    is_momentary: bool,
    active_low: bool,
    last_raw: bool,
    stable_state: bool,
    last_edge_at: Instant,
    toggle_count: u8,
    window_start: Option<Instant>,
    hold_start: Option<Instant>,
}

impl SwitchTrigger {
    /// Create a new trigger tracker.
    /// - `is_momentary`: true for push buttons / onboard GPIO9 BOOT (enables 5s hold).
    ///                   false for latching rocker switches (5x rapid edge toggle only).
    /// - `active_low`:   true when pressed/ON reads `false` (GND with internal pull-up).
    /// - `initial_level`: initial raw pin level at startup (`pin.is_high()`).
    pub fn new(is_momentary: bool, active_low: bool, initial_level: bool) -> Self {
        let now = Instant::now();
        Self {
            is_momentary,
            active_low,
            last_raw: initial_level,
            stable_state: initial_level,
            last_edge_at: now,
            toggle_count: 0,
            window_start: None,
            hold_start: None,
        }
    }

    /// Call periodically (e.g., every 10–20 ms) with the raw pin level (`pin.is_high()`).
    /// Returns `true` when the portal-entry condition is met.
    pub fn update(&mut self, raw_is_high: bool) -> bool {
        let now = Instant::now();

        // 1. Debounce raw pin transitions
        if raw_is_high != self.last_raw {
            self.last_raw = raw_is_high;
            self.last_edge_at = now;
        }

        if raw_is_high != self.stable_state && now.duration_since(self.last_edge_at) >= DEBOUNCE_DURATION {
            self.stable_state = raw_is_high;

            // Count every debounced edge (ON->OFF or OFF->ON) for rocker switches
            if !self.is_momentary {
                match self.window_start {
                    Some(start) if now.duration_since(start) <= TOGGLE_WINDOW => {
                        self.toggle_count = self.toggle_count.saturating_add(1);
                    }
                    _ => {
                        self.window_start = Some(now);
                        self.toggle_count = 1;
                    }
                }

                if self.toggle_count >= TOGGLE_COUNT_TARGET {
                    self.toggle_count = 0;
                    self.window_start = None;
                    return true;
                }
            }
        }

        // Expire stale toggle window
        if let Some(start) = self.window_start {
            if now.duration_since(start) > TOGGLE_WINDOW {
                self.toggle_count = 0;
                self.window_start = None;
            }
        }

        // 2. 5-second continuous hold check (momentary buttons & GPIO9 BOOT only)
        if self.is_momentary {
            let is_pressed = if self.active_low { !self.stable_state } else { self.stable_state };
            if is_pressed {
                let start = *self.hold_start.get_or_insert(now);
                if now.duration_since(start) >= HOLD_DURATION {
                    self.hold_start = None;
                    return true;
                }
            } else {
                self.hold_start = None;
            }
        }

        false
    }
}