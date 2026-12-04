# Client machine resources

`PlayerOne/MachineResource` collects read-only local Windows resource and power telemetry for the client machine. Call `machine_resource::collect_machine_resource(print_errors)` for an owned in-memory snapshot or call individual functions in `machine_resource::helpers`. The caller controls the snapshot's lifetime. Each call reads the current Windows view. The ETW entry point starts the process monitor independently.

| Snapshot field | Standalone helper | Returned data |
| --- | --- | --- |
| `cpu` | `query_cpu_resources(print_errors)` | `CpuResources { logical_processors, available_percent, used_percent }` using `GetActiveProcessorCount(ALL_PROCESSOR_GROUPS)` and two `GetSystemTimes` reads spaced by `CPU_SAMPLE_INTERVAL_MS` (100 ms). `available_percent` is system-wide idle percentage; `used_percent` is active CPU percentage. |
| `memory` | `query_memory_resources(print_errors)` | `MemoryResources { total_physical_bytes, available_physical_bytes, used_physical_bytes, memory_load_percent }` from `GlobalMemoryStatusEx`. |
| `system_drive` | `query_system_drive(print_errors)` | `SystemDrive` (`Copy`, inline `[u8; 3]`, e.g. `C:\`) resolved from `GetSystemWindowsDirectoryW` using a 260-unit stack buffer, avoiding mutable environment variables such as `%SystemDrive%`. Use `.letter()` or `.as_str()`. |
| `system_disk` | `query_system_disk_space(print_errors)` / `query_disk_space(root_path, print_errors)` | `DiskResources { drive, total_bytes, available_bytes, total_free_bytes, used_bytes }` (`Copy`) from `GetDiskFreeSpaceExW` using a 260-unit stack path buffer. `drive` is `Some(SystemDrive)` when the path starts with a drive root and `None` for UNC/drive-less paths. `available_bytes` respects caller disk quotas; `total_free_bytes` is total unallocated volume space. |
| `power.battery` | `query_battery_status(print_errors)` | `BatteryStatus { ac_power, plugged_in, battery_present, charging, charge_level, charge_percent, battery_saver_enabled, remaining_seconds }` (`Copy`) from `GetSystemPowerStatus`. `plugged_in` reports AC line state (`Some(true)` plugged in, `Some(false)` on battery, `None` unknown); `battery_present` is `Some(false)` on desktops/VMs with no battery. |
| `power.active_scheme` | `query_power_scheme(print_errors)` | `PowerScheme` (`Copy`): `PowerSaver`, `Balanced`, `HighPerformance`, `UltimatePerformance`, or `Custom(PowerGuid)` from `PowerGetActiveScheme`. |
| `power.effective_mode` | `query_effective_power_mode(print_errors)` | `EffectivePowerMode` (`Copy`): `BatterySaver`, `BetterBattery`, `Balanced`, `HighPerformance`, `MaxPerformance`, `GameMode`, `MixedReality`, or `Unknown(raw)` from `PowerRegisterForEffectivePowerModeNotifications` (`EFFECTIVE_POWER_MODE_V2`). |

All returned data types are `Copy` and perform zero Rust heap allocations on the success path (common Windows paths fit inside the 260-unit stack buffers; `io::Error` only allocates on failure). Each fallible query carries its own `io::Result` so one unavailable subsystem does not discard the remaining fields. `print_errors` controls diagnostics through `ErrorHandle`. `query_power_resources(print_errors)` collects `battery`, `active_scheme`, and `effective_mode` together.

```rust
use crate::machine_resource::{EffectivePowerMode, PowerScheme, collect_machine_resource};

let resources = collect_machine_resource(false);

if let Ok(cpu) = resources.cpu
{
    println!("CPU: {} logical cores, {:.1}% available", cpu.logical_processors, cpu.available_percent);
}

if let Ok(ram) = resources.memory
{
    println!("RAM: {} / {} bytes available ({}% load)", ram.available_physical_bytes, ram.total_physical_bytes, ram.memory_load_percent);
}

if let Ok(disk) = resources.system_disk
{
    println!("OS Disk {:?}: {} / {} bytes available", disk.drive, disk.available_bytes, disk.total_bytes);
}

if let Ok(battery) = resources.power.battery
{
    println!("Plugged in: {:?}, battery saver: {}", battery.plugged_in, battery.battery_saver_enabled);
}

if let Ok(scheme) = resources.power.active_scheme
{
    println!("Power scheme: {scheme:?} (high power={})", matches!(scheme, PowerScheme::HighPerformance | PowerScheme::UltimatePerformance));
}

if let Ok(mode) = resources.power.effective_mode
{
    println!("Effective power mode: {mode:?} (low power={})", matches!(mode, EffectivePowerMode::BatterySaver | EffectivePowerMode::BetterBattery));
}
```

## Example snapshot output

```rust
let resources = crate::machine_resource::collect_machine_resource(false);
println!("{resources:#?}");
```

Values depend on the local machine and current load:

```text
MachineResource {
    cpu: Ok(
        CpuResources {
            logical_processors: 16,
            available_percent: 91.25,
            used_percent: 8.75,
        },
    ),
    memory: Ok(
        MemoryResources {
            total_physical_bytes: 34359738368,
            available_physical_bytes: 19327352832,
            used_physical_bytes: 15032385536,
            memory_load_percent: 43,
        },
    ),
    system_drive: Ok(
        SystemDrive(
            "C:\\",
        ),
    ),
    system_disk: Ok(
        DiskResources {
            drive: Some(
                SystemDrive(
                    "C:\\",
                ),
            ),
            total_bytes: 1000202039296,
            available_bytes: 412316860416,
            total_free_bytes: 412316860416,
            used_bytes: 587885178880,
        },
    ),
    power: PowerResources {
        battery: Ok(
            BatteryStatus {
                ac_power: PluggedIn,
                plugged_in: Some(
                    true,
                ),
                battery_present: Some(
                    false,
                ),
                charging: Some(
                    false,
                ),
                charge_level: NoBattery,
                charge_percent: None,
                battery_saver_enabled: false,
                remaining_seconds: None,
            },
        ),
        active_scheme: Ok(
            Balanced,
        ),
        effective_mode: Ok(
            Balanced,
        ),
    },
}
```

## Notes and limits

- `query_cpu_resources` sleeps for `CPU_SAMPLE_INTERVAL_MS` (100 ms) between two `GetSystemTimes` reads to compute an instantaneous availability percentage. Call individual helpers when you do not want that 100 ms sampling window.
- On Windows 10/11 systems using Modern Standby, `power.active_scheme` typically stays `Balanced` while the Settings **Power mode** slider and Battery Saver change `power.effective_mode`. Check both when deciding whether to throttle scans on low-power or battery-powered machines.
- `query_disk_space` accepts any valid Windows drive root or directory path (for example, `OsStr::new("D:\\")`) and rejects empty strings or embedded NUL characters with `InvalidInput`.

## Windows API references

- CPU: [GetActiveProcessorCount](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-getactiveprocessorcount), [GetSystemTimes](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-getsystemtimes)
- RAM: [GlobalMemoryStatusEx](https://learn.microsoft.com/en-us/windows/win32/api/sysinfoapi/nf-sysinfoapi-globalmemorystatusex), [MEMORYSTATUSEX](https://learn.microsoft.com/en-us/windows/win32/api/sysinfoapi/ns-sysinfoapi-memorystatusex)
- OS system drive and disk space: [GetSystemWindowsDirectoryW](https://learn.microsoft.com/en-us/windows/win32/api/sysinfoapi/nf-sysinfoapi-getsystemwindowsdirectoryw), [GetDiskFreeSpaceExW](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-getdiskfreespaceexw)
- Battery and power modes: [GetSystemPowerStatus](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-getsystempowerstatus), [PowerGetActiveScheme](https://learn.microsoft.com/en-us/windows/win32/api/powersetting/nf-powersetting-powergetactivescheme), [PowerRegisterForEffectivePowerModeNotifications](https://learn.microsoft.com/en-us/windows/win32/api/powersetting/nf-powersetting-powerregisterforeffectivepowermodenotifications)
