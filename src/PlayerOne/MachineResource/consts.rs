use windows_sys::Win32::System::Power::{EFFECTIVE_POWER_MODE, EffectivePowerModeBalanced, EffectivePowerModeBatterySaver, EffectivePowerModeBetterBattery, EffectivePowerModeGameMode, EffectivePowerModeHighPerformance, EffectivePowerModeMaxPerformance, EffectivePowerModeMixedReality};
use windows_sys::core::GUID;

/// Duration in milliseconds between two GetSystemTimes snapshots used to measure CPU availability.
pub(super) const CPU_SAMPLE_INTERVAL_MS: u64 = 100;

/// Stack UTF-16 buffer capacity for common Windows directory and drive paths before falling back to heap allocation.
pub(super) const STACK_PATH_UNITS: usize = 260;

/// Maximum UTF-16 code units accepted from GetSystemWindowsDirectoryW.
pub(super) const MAX_WINDOWS_DIR_UNITS: usize = 32_768;

/// Timeout in milliseconds while waiting for Windows to deliver the initial effective power mode callback.
pub(super) const EFFECTIVE_POWER_MODE_TIMEOUT_MS: u64 = 1_000;

/// SYSTEM_POWER_STATUS AC line offline (running on battery).
pub(super) const AC_LINE_OFFLINE: u8 = 0;

/// SYSTEM_POWER_STATUS AC line online (plugged in).
pub(super) const AC_LINE_ONLINE: u8 = 1;

/// SYSTEM_POWER_STATUS battery charge above 66 percent.
pub(super) const BATTERY_FLAG_HIGH: u8 = 1;

/// SYSTEM_POWER_STATUS battery charge below 33 percent.
pub(super) const BATTERY_FLAG_LOW: u8 = 2;

/// SYSTEM_POWER_STATUS battery charge below 5 percent.
pub(super) const BATTERY_FLAG_CRITICAL: u8 = 4;

/// SYSTEM_POWER_STATUS battery currently charging.
pub(super) const BATTERY_FLAG_CHARGING: u8 = 8;

/// SYSTEM_POWER_STATUS indicator that no system battery is installed.
pub(super) const BATTERY_FLAG_NO_SYSTEM_BATTERY: u8 = 128;

/// SYSTEM_POWER_STATUS indicator that battery status is unknown.
pub(super) const BATTERY_FLAG_UNKNOWN: u8 = 255;

/// SYSTEM_POWER_STATUS indicator that battery percentage is unknown.
pub(super) const BATTERY_PERCENT_UNKNOWN: u8 = 255;

/// SYSTEM_POWER_STATUS indicator that remaining battery runtime is unknown.
pub(super) const BATTERY_TIME_UNKNOWN: u32 = u32::MAX;

/// SYSTEM_POWER_STATUS flag indicating Windows Battery Saver is enabled.
pub(super) const SYSTEM_STATUS_BATTERY_SAVER_ON: u8 = 1;

/// Built-in Windows Power Saver scheme GUID (GUID_MAX_POWER_SAVINGS).
pub(super) const POWER_SCHEME_POWER_SAVER: GUID = GUID::from_u128(0xa1841308_3541_4fab_bc81_f71556f20b4a);

/// Built-in Windows Balanced scheme GUID (GUID_TYPICAL_POWER_SAVINGS).
pub(super) const POWER_SCHEME_BALANCED: GUID = GUID::from_u128(0x381b4222_f694_41f0_9685_ff5bb260df2e);

/// Built-in Windows High Performance scheme GUID (GUID_MIN_POWER_SAVINGS).
pub(super) const POWER_SCHEME_HIGH_PERFORMANCE: GUID = GUID::from_u128(0x8c5e7fda_e8bf_4a96_9a85_a6e23a8c635c);

/// Built-in Windows Ultimate Performance scheme GUID.
pub(super) const POWER_SCHEME_ULTIMATE_PERFORMANCE: GUID = GUID::from_u128(0xe9a42b02_d5df_448d_aa00_03f14749eb61);

/// Uppercase aliases for Windows effective power mode constants used in match patterns.
pub(super) const EFFECTIVE_POWER_MODE_BATTERY_SAVER: EFFECTIVE_POWER_MODE = EffectivePowerModeBatterySaver;
pub(super) const EFFECTIVE_POWER_MODE_BETTER_BATTERY: EFFECTIVE_POWER_MODE = EffectivePowerModeBetterBattery;
pub(super) const EFFECTIVE_POWER_MODE_BALANCED: EFFECTIVE_POWER_MODE = EffectivePowerModeBalanced;
pub(super) const EFFECTIVE_POWER_MODE_HIGH_PERFORMANCE: EFFECTIVE_POWER_MODE = EffectivePowerModeHighPerformance;
pub(super) const EFFECTIVE_POWER_MODE_MAX_PERFORMANCE: EFFECTIVE_POWER_MODE = EffectivePowerModeMaxPerformance;
pub(super) const EFFECTIVE_POWER_MODE_GAME_MODE: EFFECTIVE_POWER_MODE = EffectivePowerModeGameMode;
pub(super) const EFFECTIVE_POWER_MODE_MIXED_REALITY: EFFECTIVE_POWER_MODE = EffectivePowerModeMixedReality;
