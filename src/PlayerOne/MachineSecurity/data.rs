use std::ffi::OsString;
use std::fmt;
use std::io;

#[path = "consts.rs"]
mod consts;

#[path = "helpers.rs"]
pub mod helpers;

/// Windows-reported Secure Boot state for the current boot.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SecureBootStatus
{
    Enabled,
    Disabled,
    LegacyBios,
}

/// Native version numbers for the running Windows installation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WindowsVersion
{
    pub major: u32,
    pub minor: u32,
    pub build: u32,
}

/// TPM specification family reported by Windows TPM Base Services.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TpmVersion
{
    V1_2,
    V2_0,
    Unknown(u32),
}

/// Independently queried TPM enabled state and specification family.
#[derive(Debug)]
pub struct TpmStatus
{
    pub enabled: io::Result<Option<bool>>,
    pub version: io::Result<Option<TpmVersion>>,
}

/// Protection state reported by Windows Security Center.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AntimalwareState
{
    On,
    Off,
    Snoozed,
    Expired,
    Unknown(i32),
}

/// Windows Security Center antivirus product GUID stored inline as a Copy value without heap allocation.
#[derive(Clone, Copy, Eq, Hash, PartialEq)]
pub struct ProductGuid
{
    pub data1: u32,
    pub data2: u16,
    pub data3: u16,
    pub data4: [u8; 8],
}


impl fmt::Display for ProductGuid
{
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result
    {
        write!(formatter, "{{{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}}}", self.data1, self.data2, self.data3, self.data4[0], self.data4[1], self.data4[2], self.data4[3], self.data4[4], self.data4[5], self.data4[6], self.data4[7])
    }
}


impl fmt::Debug for ProductGuid
{
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result
    {
        fmt::Display::fmt(self, formatter)
    }
}

/// Display name, state, and optional inline registration GUID of an antivirus product.
#[derive(Debug, Eq, PartialEq)]
pub struct AntimalwareProvider
{
    pub name: OsString,
    pub state: AntimalwareState,
    vendor_id: Option<ProductGuid>,
}


impl AntimalwareProvider
{
    /// Returns the Windows Security Center product GUID when the registration can be matched.
    pub const fn vendor_id(&self) -> Option<ProductGuid>
    {
        self.vendor_id
    }
}

/// Configured mode for Windows Explorer's Check apps and files feature.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SmartScreenMode
{
    Disabled,
    Enabled,
    Warn,
    WarnAndPreventBypass,
    RequireAdministrator,
}

/// Machine configuration source used to determine the reported SmartScreen mode.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SmartScreenSource
{
    MachinePolicy,
    LocalSetting,
    WindowsDefault,
}

/// SmartScreen configuration and its source.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SmartScreenStatus
{
    pub mode: SmartScreenMode,
    pub source: SmartScreenSource,
}

/// Owned, in-memory snapshot with independent results for fallible security queries.
#[derive(Debug)]
pub struct MachineSecurity
{
    pub secure_boot: io::Result<SecureBootStatus>,
    pub windows_version: io::Result<WindowsVersion>,
    pub tpm: TpmStatus,
    pub hypervisor_present: bool,
    pub antimalware_providers: io::Result<Vec<AntimalwareProvider>>,
    pub smartscreen: io::Result<SmartScreenStatus>,
}


/// Collects the local machine security state and optionally reports query errors through ErrorHandle.
pub fn collect_machine_security(print_errors: bool) -> MachineSecurity
{
    MachineSecurity
    {
        secure_boot: helpers::query_secure_boot(print_errors),
        windows_version: helpers::query_windows_version(print_errors),
        tpm: helpers::query_tpm_status(print_errors),
        hypervisor_present: helpers::is_hypervisor_present(),
        antimalware_providers: helpers::query_antimalware_providers(print_errors),
        smartscreen: helpers::query_smartscreen_status(print_errors),
    }
}
