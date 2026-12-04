use std::ffi::OsStr;
use std::fmt;
use std::io;
use std::str;

#[path = "consts.rs"]
mod consts;

#[path = "helpers.rs"]
pub mod helpers;

/// Logical processor count and sampled CPU availability percentages for the local machine.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct CpuResources
{
    pub logical_processors: u32,
    pub available_percent: f64,
    pub used_percent: f64,
}

/// Physical RAM totals and Windows memory load percentage.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MemoryResources
{
    pub total_physical_bytes: u64,
    pub available_physical_bytes: u64,
    pub used_physical_bytes: u64,
    pub memory_load_percent: u32,
}

/// Validated uppercase Windows drive root (for example, C:\) stored inline without heap allocation.
#[derive(Clone, Copy, Eq, Hash, PartialEq)]
pub struct SystemDrive
{
    root: [u8; 3],
}


impl SystemDrive
{
    /// Constructs a validated uppercase drive root from an ASCII letter byte.
    pub const fn from_ascii_letter(letter: u8) -> Option<Self>
    {
        if !letter.is_ascii_alphabetic()
        {
            return None;
        }

        Some(Self
        {
            root: [letter.to_ascii_uppercase(), b':', b'\\'],
        })
    }


    /// Returns the uppercase ASCII drive letter (for example, 'C').
    pub const fn letter(self) -> char
    {
        self.root[0] as char
    }


    /// Returns the drive root slice (for example, "C:\\") without allocating.
    pub const fn as_str(&self) -> &str
    {
        match str::from_utf8(&self.root)
        {
            Ok(text) => text,
            Err(_) => "",
        }
    }
}


impl fmt::Debug for SystemDrive
{
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result
    {
        formatter.debug_tuple("SystemDrive").field(&self.as_str()).finish()
    }
}


impl fmt::Display for SystemDrive
{
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result
    {
        formatter.write_str(self.as_str())
    }
}

/// Capacity and free-space figures for a volume or directory path stored inline without heap allocation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DiskResources
{
    pub drive: Option<SystemDrive>,
    pub total_bytes: u64,
    pub available_bytes: u64,
    pub total_free_bytes: u64,
    pub used_bytes: u64,
}

/// External AC adapter connection state reported by Windows.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AcPowerState
{
    PluggedIn,
    OnBattery,
    Unknown,
}

/// Coarse battery charge state reported in SYSTEM_POWER_STATUS.BatteryFlag.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BatteryChargeLevel
{
    High,
    Normal,
    Low,
    Critical,
    NoBattery,
    Unknown,
}

/// Battery presence, AC connection, charge level, Battery Saver flag, and estimated runtime.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BatteryStatus
{
    pub ac_power: AcPowerState,
    pub plugged_in: Option<bool>,
    pub battery_present: Option<bool>,
    pub charging: Option<bool>,
    pub charge_level: BatteryChargeLevel,
    pub charge_percent: Option<u8>,
    pub battery_saver_enabled: bool,
    pub remaining_seconds: Option<u32>,
}

/// Windows power scheme GUID stored inline as a Copy value without heap allocation.
#[derive(Clone, Copy, Eq, Hash, PartialEq)]
pub struct PowerGuid
{
    pub data1: u32,
    pub data2: u16,
    pub data3: u16,
    pub data4: [u8; 8],
}


impl fmt::Display for PowerGuid
{
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result
    {
        write!(formatter, "{{{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}}}", self.data1, self.data2, self.data3, self.data4[0], self.data4[1], self.data4[2], self.data4[3], self.data4[4], self.data4[5], self.data4[6], self.data4[7])
    }
}


impl fmt::Debug for PowerGuid
{
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result
    {
        fmt::Display::fmt(self, formatter)
    }
}

/// Active Windows power plan reported by PowerGetActiveScheme without heap allocation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PowerScheme
{
    PowerSaver,
    Balanced,
    HighPerformance,
    UltimatePerformance,
    Custom(PowerGuid),
}

/// Effective Windows power mode combining the modern power slider, Battery Saver, and Game Mode.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EffectivePowerMode
{
    BatterySaver,
    BetterBattery,
    Balanced,
    HighPerformance,
    MaxPerformance,
    GameMode,
    MixedReality,
    Unknown(i32),
}

/// Independently queried battery state, active power scheme, and effective power mode.
#[derive(Debug)]
pub struct PowerResources
{
    pub battery: io::Result<BatteryStatus>,
    pub active_scheme: io::Result<PowerScheme>,
    pub effective_mode: io::Result<EffectivePowerMode>,
}

/// Owned, in-memory snapshot of local CPU, RAM, OS system drive, disk space, and power/battery state.
#[derive(Debug)]
pub struct MachineResource
{
    pub cpu: io::Result<CpuResources>,
    pub memory: io::Result<MemoryResources>,
    pub system_drive: io::Result<SystemDrive>,
    pub system_disk: io::Result<DiskResources>,
    pub power: PowerResources,
}


/// Collects the local machine resource snapshot without heap allocations on the success path and optionally reports query errors through ErrorHandle.
pub fn collect_machine_resource(print_errors: bool) -> MachineResource
{
    let system_drive = helpers::query_system_drive(print_errors);
    let system_disk = match &system_drive
    {
        Ok(drive) => helpers::query_disk_space(OsStr::new(drive.as_str()), print_errors),
        Err(error) => Err(io::Error::new(error.kind(), error.to_string())),
    };

    MachineResource
    {
        cpu: helpers::query_cpu_resources(print_errors),
        memory: helpers::query_memory_resources(print_errors),
        system_drive,
        system_disk,
        power: helpers::query_power_resources(print_errors),
    }
}
