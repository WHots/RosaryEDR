use std::ffi::{OsStr, c_void};
use std::io;
use std::mem::size_of;
use std::os::windows::ffi::OsStrExt;
use std::ptr::null_mut;
use std::sync::{Condvar, Mutex};
use std::thread::sleep;
use std::time::Duration;
use windows_sys::Win32::Foundation::{ERROR_SUCCESS, E_ACCESSDENIED, E_OUTOFMEMORY, FILETIME, LocalFree};
use windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;
use windows_sys::Win32::System::Power::{EFFECTIVE_POWER_MODE, EFFECTIVE_POWER_MODE_V2, GetSystemPowerStatus, PowerGetActiveScheme, PowerRegisterForEffectivePowerModeNotifications, PowerUnregisterFromEffectivePowerModeNotifications, SYSTEM_POWER_STATUS};
use windows_sys::Win32::System::SystemInformation::{GetSystemWindowsDirectoryW, GlobalMemoryStatusEx, MEMORYSTATUSEX};
use windows_sys::Win32::System::Threading::{ALL_PROCESSOR_GROUPS, GetActiveProcessorCount, GetSystemTimes};
use windows_sys::core::{GUID, HRESULT};

use super::consts::{AC_LINE_OFFLINE, AC_LINE_ONLINE, BATTERY_FLAG_CHARGING, BATTERY_FLAG_CRITICAL, BATTERY_FLAG_HIGH, BATTERY_FLAG_LOW, BATTERY_FLAG_NO_SYSTEM_BATTERY, BATTERY_FLAG_UNKNOWN, BATTERY_PERCENT_UNKNOWN, BATTERY_TIME_UNKNOWN, CPU_SAMPLE_INTERVAL_MS, EFFECTIVE_POWER_MODE_BALANCED, EFFECTIVE_POWER_MODE_BATTERY_SAVER, EFFECTIVE_POWER_MODE_BETTER_BATTERY, EFFECTIVE_POWER_MODE_GAME_MODE, EFFECTIVE_POWER_MODE_HIGH_PERFORMANCE, EFFECTIVE_POWER_MODE_MAX_PERFORMANCE, EFFECTIVE_POWER_MODE_MIXED_REALITY, EFFECTIVE_POWER_MODE_TIMEOUT_MS, MAX_WINDOWS_DIR_UNITS, POWER_SCHEME_BALANCED, POWER_SCHEME_HIGH_PERFORMANCE, POWER_SCHEME_POWER_SAVER, POWER_SCHEME_ULTIMATE_PERFORMANCE, STACK_PATH_UNITS, SYSTEM_STATUS_BATTERY_SAVER_ON};
use super::{AcPowerState, BatteryChargeLevel, BatteryStatus, CpuResources, DiskResources, EffectivePowerMode, MemoryResources, PowerGuid, PowerResources, PowerScheme, SystemDrive};
use crate::error_handle::{handle_last_error, handle_std_error, handle_win32_error};

/// Queries active logical processor count and samples system CPU availability over CPU_SAMPLE_INTERVAL_MS.
/// SAFETY: GetActiveProcessorCount and GetSystemTimes receive valid arguments and writable local FILETIME outputs.
pub fn query_cpu_resources(print_errors: bool) -> io::Result<CpuResources>
{
    let logical_processors = unsafe { GetActiveProcessorCount(ALL_PROCESSOR_GROUPS) };

    if logical_processors == 0
    {
        return Err(handle_last_error("Querying active logical processor count", print_errors));
    }

    let (idle_start, kernel_start, user_start) = read_system_times(print_errors)?;
    sleep(Duration::from_millis(CPU_SAMPLE_INTERVAL_MS));
    let (idle_end, kernel_end, user_end) = read_system_times(print_errors)?;

    let idle_delta = idle_end.saturating_sub(idle_start);
    let kernel_delta = kernel_end.saturating_sub(kernel_start);
    let user_delta = user_end.saturating_sub(user_start);
    let total_delta = kernel_delta.saturating_add(user_delta);

    if total_delta == 0
    {
        return Err(report_error(io::ErrorKind::InvalidData, "System CPU times did not advance during the sample interval", "Querying CPU availability", print_errors));
    }

    let idle_clamped = idle_delta.min(total_delta);
    let available_percent = (idle_clamped as f64 / total_delta as f64) * 100.0;
    let used_percent = ((total_delta - idle_clamped) as f64 / total_delta as f64) * 100.0;

    Ok(CpuResources
    {
        logical_processors,
        available_percent,
        used_percent,
    })
}


/// Queries physical RAM capacity, available bytes, used bytes, and Windows memory load percentage.
/// SAFETY: GlobalMemoryStatusEx receives a writable MEMORYSTATUSEX with dwLength set to its exact byte size.
pub fn query_memory_resources(print_errors: bool) -> io::Result<MemoryResources>
{
    let mut status = MEMORYSTATUSEX
    {
        dwLength: size_of::<MEMORYSTATUSEX>() as u32,
        ..Default::default()
    };

    if unsafe { GlobalMemoryStatusEx(&mut status) } == 0
    {
        return Err(handle_last_error("Querying physical memory status", print_errors));
    }

    Ok(MemoryResources
    {
        total_physical_bytes: status.ullTotalPhys,
        available_physical_bytes: status.ullAvailPhys,
        used_physical_bytes: status.ullTotalPhys.saturating_sub(status.ullAvailPhys),
        memory_load_percent: status.dwMemoryLoad,
    })
}


/// Resolves the OS installation drive root (for example, C:\) from GetSystemWindowsDirectoryW using a stack fast path and without relying on environment variables.
/// SAFETY: GetSystemWindowsDirectoryW writes within the supplied UTF-16 buffer capacity and returns the count of written units.
pub fn query_system_drive(print_errors: bool) -> io::Result<SystemDrive>
{
    let context = "Querying OS system drive";
    let mut stack_buffer = [0_u16; STACK_PATH_UNITS];
    let written = unsafe { GetSystemWindowsDirectoryW(stack_buffer.as_mut_ptr(), stack_buffer.len() as u32) };

    if written == 0
    {
        return Err(handle_last_error(context, print_errors));
    }

    if (written as usize) < stack_buffer.len()
    {
        return parse_drive_root(&stack_buffer[..written as usize]).ok_or_else(|| report_error(io::ErrorKind::InvalidData, "The Windows directory path does not start with a valid drive root", context, print_errors));
    }

    if written as usize > MAX_WINDOWS_DIR_UNITS
    {
        return Err(report_error(io::ErrorKind::InvalidData, "The Windows directory path exceeds the supported buffer limit", context, print_errors));
    }

    let required = written;
    let mut heap_buffer = Vec::new();

    heap_buffer.try_reserve_exact(required as usize).map_err(|_| report_error(io::ErrorKind::OutOfMemory, "Could not allocate the Windows directory buffer", context, print_errors))?;
    heap_buffer.resize(required as usize, 0);

    let written = unsafe { GetSystemWindowsDirectoryW(heap_buffer.as_mut_ptr(), required) };

    if written == 0
    {
        return Err(handle_last_error(context, print_errors));
    }

    if written >= required
    {
        return Err(report_error(io::ErrorKind::InvalidData, "GetSystemWindowsDirectoryW returned an invalid path length", context, print_errors));
    }

    parse_drive_root(&heap_buffer[..written as usize]).ok_or_else(|| report_error(io::ErrorKind::InvalidData, "The Windows directory path does not start with a valid drive root", context, print_errors))
}


/// Queries total, caller-available, total-free, and used bytes for a volume or directory path via GetDiskFreeSpaceExW using a stack path buffer.
/// SAFETY: The UTF-16 path is NUL-terminated with no interior NULs, and all output pointers reference writable local u64 values.
pub fn query_disk_space(root_path: &OsStr, print_errors: bool) -> io::Result<DiskResources>
{
    let context = "Querying disk space";

    if root_path.is_empty()
    {
        return Err(report_error(io::ErrorKind::InvalidInput, "Supply a nonempty drive or directory path", context, print_errors));
    }

    let mut stack_path = [0_u16; STACK_PATH_UNITS];
    let mut stack_len = 0_usize;
    let mut heap_path = Vec::new();
    let mut using_heap = false;

    for unit in root_path.encode_wide()
    {
        if unit == 0
        {
            return Err(report_error(io::ErrorKind::InvalidInput, "The disk path contains an embedded NUL character", context, print_errors));
        }

        if !using_heap && stack_len + 1 < stack_path.len()
        {
            stack_path[stack_len] = unit;
            stack_len += 1;
        }
        else
        {
            if !using_heap
            {
                heap_path.try_reserve(stack_len + 2).map_err(|_| report_error(io::ErrorKind::OutOfMemory, "Could not allocate the disk path buffer", context, print_errors))?;
                heap_path.extend_from_slice(&stack_path[..stack_len]);
                using_heap = true;
            }

            heap_path.try_reserve(2).map_err(|_| report_error(io::ErrorKind::OutOfMemory, "Could not grow the disk path buffer", context, print_errors))?;
            heap_path.push(unit);
        }
    }

    let wide_slice = if using_heap
    {
        heap_path.push(0);
        &heap_path[..]
    }
    else
    {
        stack_path[stack_len] = 0;
        &stack_path[..stack_len + 1]
    };

    let mut available_bytes = 0_u64;
    let mut total_bytes = 0_u64;
    let mut total_free_bytes = 0_u64;

    if unsafe { GetDiskFreeSpaceExW(wide_slice.as_ptr(), &mut available_bytes, &mut total_bytes, &mut total_free_bytes) } == 0
    {
        return Err(handle_last_error(context, print_errors));
    }

    Ok(DiskResources
    {
        drive: parse_drive_root(&wide_slice[..wide_slice.len() - 1]),
        total_bytes,
        available_bytes,
        total_free_bytes,
        used_bytes: total_bytes.saturating_sub(total_free_bytes),
    })
}


/// Resolves the OS installation drive and queries its disk capacity and available space.
pub fn query_system_disk_space(print_errors: bool) -> io::Result<DiskResources>
{
    let drive = query_system_drive(print_errors)?;
    query_disk_space(OsStr::new(drive.as_str()), print_errors)
}


/// Collects battery status, active power scheme, and effective power mode independently.
pub fn query_power_resources(print_errors: bool) -> PowerResources
{
    PowerResources
    {
        battery: query_battery_status(print_errors),
        active_scheme: query_power_scheme(print_errors),
        effective_mode: query_effective_power_mode(print_errors),
    }
}


/// Queries AC adapter state, battery presence/charge, Battery Saver flag, and estimated runtime via GetSystemPowerStatus.
/// SAFETY: GetSystemPowerStatus writes one initialized local SYSTEM_POWER_STATUS record.
pub fn query_battery_status(print_errors: bool) -> io::Result<BatteryStatus>
{
    let mut status = SYSTEM_POWER_STATUS::default();

    if unsafe { GetSystemPowerStatus(&mut status) } == 0
    {
        return Err(handle_last_error("Querying system battery and AC status", print_errors));
    }

    let (ac_power, plugged_in) = match status.ACLineStatus
    {
        AC_LINE_ONLINE => (AcPowerState::PluggedIn, Some(true)),
        AC_LINE_OFFLINE => (AcPowerState::OnBattery, Some(false)),
        _ => (AcPowerState::Unknown, None),
    };

    let (battery_present, charging, charge_level) = if status.BatteryFlag == BATTERY_FLAG_UNKNOWN
    {
        (None, None, BatteryChargeLevel::Unknown)
    }
    else if status.BatteryFlag & BATTERY_FLAG_NO_SYSTEM_BATTERY != 0
    {
        (Some(false), Some(false), BatteryChargeLevel::NoBattery)
    }
    else
    {
        let level = if status.BatteryFlag & BATTERY_FLAG_CRITICAL != 0
        {
            BatteryChargeLevel::Critical
        }
        else if status.BatteryFlag & BATTERY_FLAG_LOW != 0
        {
            BatteryChargeLevel::Low
        }
        else if status.BatteryFlag & BATTERY_FLAG_HIGH != 0
        {
            BatteryChargeLevel::High
        }
        else
        {
            BatteryChargeLevel::Normal
        };

        (Some(true), Some(status.BatteryFlag & BATTERY_FLAG_CHARGING != 0), level)
    };

    let charge_percent = if battery_present == Some(false) || status.BatteryLifePercent == BATTERY_PERCENT_UNKNOWN || status.BatteryLifePercent > 100
    {
        None
    }
    else
    {
        Some(status.BatteryLifePercent)
    };

    let remaining_seconds = if battery_present == Some(false) || status.BatteryLifeTime == BATTERY_TIME_UNKNOWN
    {
        None
    }
    else
    {
        Some(status.BatteryLifeTime)
    };

    Ok(BatteryStatus
    {
        ac_power,
        plugged_in,
        battery_present,
        charging,
        charge_level,
        charge_percent,
        battery_saver_enabled: status.SystemStatusFlag == SYSTEM_STATUS_BATTERY_SAVER_ON,
        remaining_seconds,
    })
}


/// Queries the active Windows power plan GUID via PowerGetActiveScheme and maps built-in plans without allocating.
/// SAFETY: PowerGetActiveScheme allocates one LocalAlloc GUID freed by LocalGuid on every return path.
pub fn query_power_scheme(print_errors: bool) -> io::Result<PowerScheme>
{
    let context = "Querying active Windows power scheme";
    let mut guid_ptr = null_mut();
    let status = unsafe { PowerGetActiveScheme(null_mut(), &mut guid_ptr) };

    if status != ERROR_SUCCESS
    {
        return Err(handle_win32_error(status, context, print_errors));
    }

    if guid_ptr.is_null()
    {
        return Err(report_error(io::ErrorKind::InvalidData, "PowerGetActiveScheme returned a null scheme GUID", context, print_errors));
    }

    let guid_guard = LocalGuid(guid_ptr);
    let guid = power_guid(unsafe { *guid_guard.0 });

    if guid == power_guid(POWER_SCHEME_POWER_SAVER)
    {
        Ok(PowerScheme::PowerSaver)
    }
    else if guid == power_guid(POWER_SCHEME_BALANCED)
    {
        Ok(PowerScheme::Balanced)
    }
    else if guid == power_guid(POWER_SCHEME_HIGH_PERFORMANCE)
    {
        Ok(PowerScheme::HighPerformance)
    }
    else if guid == power_guid(POWER_SCHEME_ULTIMATE_PERFORMANCE)
    {
        Ok(PowerScheme::UltimatePerformance)
    }
    else
    {
        Ok(PowerScheme::Custom(guid))
    }
}


/// Queries the current Windows effective power mode (modern power slider, Battery Saver, and Game Mode) by capturing the immediate notification callback.
/// SAFETY: state outlives registration; the mutex lock is dropped before PowerUnregisterFromEffectivePowerModeNotifications drains callbacks so no callback can deadlock or access freed state.
pub fn query_effective_power_mode(print_errors: bool) -> io::Result<EffectivePowerMode>
{
    let context = "Querying effective Windows power mode";
    let state = EffectivePowerModeState
    {
        mode: Mutex::new(None),
        ready: Condvar::new(),
    };
    let mut handle = null_mut();
    let status = unsafe { PowerRegisterForEffectivePowerModeNotifications(EFFECTIVE_POWER_MODE_V2, Some(effective_power_mode_callback), (&state as *const EffectivePowerModeState).cast(), &mut handle) };

    check_hresult(status, context, print_errors)?;

    if handle.is_null()
    {
        return Err(report_error(io::ErrorKind::InvalidData, "PowerRegisterForEffectivePowerModeNotifications returned a null handle", context, print_errors));
    }

    let registration = EffectivePowerModeRegistration(handle);
    let timeout = Duration::from_millis(EFFECTIVE_POWER_MODE_TIMEOUT_MS);
    let guard = state.mode.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    let (guard, _) = state.ready.wait_timeout_while(guard, timeout, |mode| mode.is_none()).unwrap_or_else(|poisoned| poisoned.into_inner());
    let raw_mode = *guard;

    drop(guard);
    drop(registration);

    let Some(raw_mode) = raw_mode else
    {
        return Err(report_error(io::ErrorKind::TimedOut, "Timed out waiting for the initial effective power mode callback", context, print_errors));
    };

    let mode = match raw_mode
    {
        EFFECTIVE_POWER_MODE_BATTERY_SAVER => EffectivePowerMode::BatterySaver,
        EFFECTIVE_POWER_MODE_BETTER_BATTERY => EffectivePowerMode::BetterBattery,
        EFFECTIVE_POWER_MODE_BALANCED => EffectivePowerMode::Balanced,
        EFFECTIVE_POWER_MODE_HIGH_PERFORMANCE => EffectivePowerMode::HighPerformance,
        EFFECTIVE_POWER_MODE_MAX_PERFORMANCE => EffectivePowerMode::MaxPerformance,
        EFFECTIVE_POWER_MODE_GAME_MODE => EffectivePowerMode::GameMode,
        EFFECTIVE_POWER_MODE_MIXED_REALITY => EffectivePowerMode::MixedReality,
        other => EffectivePowerMode::Unknown(other),
    };

    Ok(mode)
}


/// Reads one snapshot of system-wide idle, kernel, and user FILETIME counters as 100-nanosecond ticks.
/// SAFETY: GetSystemTimes receives three writable local FILETIME structures.
fn read_system_times(print_errors: bool) -> io::Result<(u64, u64, u64)>
{
    let mut idle = FILETIME::default();
    let mut kernel = FILETIME::default();
    let mut user = FILETIME::default();

    if unsafe { GetSystemTimes(&mut idle, &mut kernel, &mut user) } == 0
    {
        return Err(handle_last_error("Querying system CPU times", print_errors));
    }

    Ok((filetime_to_u64(idle), filetime_to_u64(kernel), filetime_to_u64(user)))
}


/// Converts a Windows FILETIME pair into a 64-bit tick count.
fn filetime_to_u64(time: FILETIME) -> u64
{
    (u64::from(time.dwHighDateTime) << 32) | u64::from(time.dwLowDateTime)
}


/// Extracts a validated drive root from a UTF-16 path starting with an ASCII drive letter and colon.
fn parse_drive_root(units: &[u16]) -> Option<SystemDrive>
{
    if units.len() < 2 || units[0] > u16::from(u8::MAX) || units[1] != u16::from(b':') || (units.len() >= 3 && units[2] != u16::from(b'\\'))
    {
        return None;
    }

    SystemDrive::from_ascii_letter(units[0] as u8)
}


/// Converts a Windows SDK GUID into an inline Copy PowerGuid value.
const fn power_guid(guid: GUID) -> PowerGuid
{
    PowerGuid
    {
        data1: guid.data1,
        data2: guid.data2,
        data3: guid.data3,
        data4: guid.data4,
    }
}


/// Preserves a failed HRESULT and reports it through ErrorHandle when enabled.
fn check_hresult(status: HRESULT, context: &str, print_errors: bool) -> io::Result<()>
{
    if status >= 0
    {
        return Ok(());
    }

    let kind = match status
    {
        E_ACCESSDENIED => io::ErrorKind::PermissionDenied,
        E_OUTOFMEMORY => io::ErrorKind::OutOfMemory,
        _ => io::ErrorKind::Other,
    };

    let description = io::Error::from_raw_os_error(status);
    Err(report_error(kind, format!("HRESULT 0x{:08X}: {description}", status as u32), context, print_errors))
}


/// Builds a contextual I/O error and reports it when enabled.
fn report_error(kind: io::ErrorKind, message: impl Into<String>, context: &str, print_errors: bool) -> io::Error
{
    let error = io::Error::new(kind, message.into());
    let _ = handle_std_error(&error, context, print_errors);
    error
}


/// Synchronization state shared briefly with the effective power mode callback while registered.
struct EffectivePowerModeState
{
    mode: Mutex<Option<EFFECTIVE_POWER_MODE>>,
    ready: Condvar,
}


/// Receives the current effective power mode from powrprof without unwinding across the FFI boundary.
/// SAFETY: context points to a live EffectivePowerModeState until PowerUnregisterFromEffectivePowerModeNotifications returns.
unsafe extern "system" fn effective_power_mode_callback(mode: EFFECTIVE_POWER_MODE, context: *const c_void)
{
    if context.is_null()
    {
        return;
    }

    let state = unsafe { &*context.cast::<EffectivePowerModeState>() };
    let mut guard = state.mode.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    *guard = Some(mode);
    state.ready.notify_all();
}


/// Owns a GUID allocated by LocalAlloc from PowerGetActiveScheme and frees it on drop.
struct LocalGuid(*mut GUID);

impl Drop for LocalGuid
{
    /// SAFETY: The non-null pointer was allocated by PowerGetActiveScheme via LocalAlloc and is freed once.
    fn drop(&mut self)
    {
        if !self.0.is_null()
        {
            unsafe { LocalFree(self.0.cast()) };
        }
    }
}


/// Owns an effective power mode notification registration and unregisters it before the callback state drops.
struct EffectivePowerModeRegistration(*mut c_void);

impl Drop for EffectivePowerModeRegistration
{
    /// SAFETY: The non-null handle was returned by PowerRegisterForEffectivePowerModeNotifications and is unregistered once.
    fn drop(&mut self)
    {
        if !self.0.is_null()
        {
            unsafe { PowerUnregisterFromEffectivePowerModeNotifications(self.0) };
        }
    }
}
