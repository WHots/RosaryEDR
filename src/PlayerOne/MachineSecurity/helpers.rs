use std::arch::x86_64::__cpuid;
use std::ffi::{OsString, c_void};
use std::io;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::ptr::{null, null_mut};
use windows_sys::Wdk::System::SystemServices::RtlGetVersion;
use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_NO_MORE_ITEMS, ERROR_PATH_NOT_FOUND, ERROR_SERVICE_NOT_ACTIVE, ERROR_SUCCESS, E_ACCESSDENIED, E_OUTOFMEMORY, REGDB_E_CLASSNOTREG, RPC_E_CHANGED_MODE, S_FALSE, SysAllocString, SysFreeString, SysStringLen, TBS_E_TPM_NOT_FOUND, VARIANT_FALSE, VARIANT_TRUE};
use windows_sys::Win32::System::Com::{CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED, CoCreateInstance, CoInitializeEx, CoSetProxyBlanket, CoUninitialize, EOAC_NONE, IIDFromString, RPC_C_AUTHN_LEVEL_PKT_PRIVACY, RPC_C_IMP_LEVEL_IMPERSONATE};
use windows_sys::Win32::System::Registry::{HKEY, HKEY_LOCAL_MACHINE, KEY_ENUMERATE_SUB_KEYS, KEY_QUERY_VALUE, REG_SAM_FLAGS, RRF_RT_REG_DWORD, RRF_RT_REG_SZ, RegCloseKey, RegEnumKeyExW, RegGetValueW, RegOpenKeyExW};
use windows_sys::Win32::System::Rpc::{RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE};
use windows_sys::Win32::System::SecurityCenter::{WSC_SECURITY_PRODUCT_STATE_EXPIRED, WSC_SECURITY_PRODUCT_STATE_OFF, WSC_SECURITY_PRODUCT_STATE_ON, WSC_SECURITY_PRODUCT_STATE_SNOOZED, WSC_SECURITY_PROVIDER_ANTIVIRUS, WSCProductList, WscGetSecurityProviderHealth};
use windows_sys::Win32::System::SystemInformation::{FirmwareTypeBios, FirmwareTypeUefi, FirmwareTypeUnknown, GetFirmwareType, OSVERSIONINFOW};
use windows_sys::Win32::System::TpmBaseServices::{TBS_SUCCESS, TPM_DEVICE_INFO, TPM_VERSION_12, TPM_VERSION_20, Tbsi_GetDeviceInfo};
use windows_sys::Win32::System::Variant::{VARIANT, VT_BOOL, VariantClear};
use windows_sys::Win32::System::Wmi::{WBEM_E_ACCESS_DENIED, WBEM_FLAG_CONNECT_USE_MAX_WAIT, WBEM_FLAG_FORWARD_ONLY, WBEM_FLAG_RETURN_IMMEDIATELY, WBEM_S_FALSE, WBEM_S_TIMEDOUT, WbemLocator};
use windows_sys::core::{BSTR, GUID, HRESULT, PCWSTR};

use super::consts::{ANTIMALWARE_DISPLAY_NAME, ANTIMALWARE_DISPLAY_NAME_MAX_UNITS, ANTIMALWARE_REGISTRATION_KEY, ANTIMALWARE_STACK_PROVIDERS, CPUID_FEATURES, CPUID_HYPERVISOR_PRESENT, IID_WBEM_LOCATOR, IID_WSC_PRODUCT_LIST, REG_KEY_IS_NOT_HERE_BRO, REGISTRY_KEY_NAME_MAX_UNITS, SECURE_BOOT_KEY, SECURE_BOOT_VALUE, SMARTSCREEN_EXPLORER_KEY, SMARTSCREEN_EXPLORER_SETTING, SMARTSCREEN_POLICY_ENABLED, SMARTSCREEN_POLICY_KEY, SMARTSCREEN_POLICY_LEVEL, SMARTSCREEN_SETTING_MAX_UNITS, TPM_CLASS, TPM_ENABLED_PROPERTY, TPM_ENUM_TIMEOUT_MS, TPM_NAMESPACE};
use super::{AntimalwareProvider, AntimalwareState, ProductGuid, SecureBootStatus, SmartScreenMode, SmartScreenSource, SmartScreenStatus, TpmStatus, TpmVersion, WindowsVersion};
use crate::error_handle::{handle_last_error, handle_ntstatus_error, handle_std_error, handle_win32_error};

/// Queries the current firmware mode and Windows' cached Secure Boot state.
/// SAFETY: Both APIs write to sized local values. The registry paths are terminated UTF-16.
pub fn query_secure_boot(print_errors: bool) -> io::Result<SecureBootStatus>
{
    let mut firmware = FirmwareTypeUnknown;
    if unsafe { GetFirmwareType(&mut firmware) } == 0
    {
        return Err(handle_last_error("Querying firmware type", print_errors));
    }

    if firmware == FirmwareTypeBios
    {
        return Ok(SecureBootStatus::LegacyBios);
    }

    let context = "Querying Secure Boot state";
    if firmware != FirmwareTypeUefi
    {
        return Err(report_error(io::ErrorKind::Unsupported, "Windows did not report a supported firmware type", context, print_errors));
    }

    let key = unsafe { open_existing_registry_key(HKEY_LOCAL_MACHINE, SECURE_BOOT_KEY, KEY_QUERY_VALUE, context, print_errors) }?;
    let mut enabled = 0_u32;
    let mut size = size_of::<u32>() as u32;
    let status = unsafe { RegGetValueW(key.0, null(), SECURE_BOOT_VALUE, RRF_RT_REG_DWORD, null_mut(), (&mut enabled as *mut u32).cast(), &mut size) };
    if status != ERROR_SUCCESS
    {
        return Err(handle_win32_error(status, context, print_errors));
    }

    if size != size_of::<u32>() as u32
    {
        return Err(report_error(io::ErrorKind::InvalidData, "Secure Boot state is not a full DWORD", context, print_errors));
    }

    match enabled
    {
        0 => Ok(SecureBootStatus::Disabled),
        1 => Ok(SecureBootStatus::Enabled),
        _ => Err(report_error(io::ErrorKind::InvalidData, "Secure Boot state must be zero or one", context, print_errors)),
    }
}


/// Returns the running Windows major, minor, and build numbers.
/// SAFETY: RtlGetVersion receives a writable structure with its size set.
pub fn query_windows_version(print_errors: bool) -> io::Result<WindowsVersion>
{
    let mut info = OSVERSIONINFOW {
        dwOSVersionInfoSize: size_of::<OSVERSIONINFOW>() as u32,
        ..Default::default()
    };

    let status = unsafe { RtlGetVersion(&mut info) };
    
    if status < 0
    {
        return Err(handle_ntstatus_error(status, "Querying Windows version", print_errors));
    }

    Ok(WindowsVersion { major: info.dwMajorVersion, minor: info.dwMinorVersion, build: info.dwBuildNumber })
}


/// Collects TPM enabled state and specification independently so either result can be used.
pub fn query_tpm_status(print_errors: bool) -> TpmStatus
{
    TpmStatus {
        enabled: query_tpm_enabled(print_errors),
        version: query_tpm_version(print_errors),
    }
}


/// Returns the enabled state of the local Win32_Tpm instance, if exposed.
/// SAFETY: COM stays initialized until the local interfaces are released. Each interface and
/// argument matches its Windows SDK signature. WMI properties are read using their VARIANT tags.
pub fn query_tpm_enabled(print_errors: bool) -> io::Result<Option<bool>>
{
    let _apartment = ComApartment::initialize(print_errors)?;
    let locator = unsafe { ComPtr::<WbemLocatorVtable>::receive(|out| CoCreateInstance(&WbemLocator, null_mut(), CLSCTX_INPROC_SERVER, &IID_WBEM_LOCATOR, out), "Creating the TPM WMI locator", print_errors) }?;
    let namespace = unsafe { Bstr::allocate(TPM_NAMESPACE, "Allocating the TPM WMI namespace", print_errors) }?;
    let services = unsafe { ComPtr::<WbemServicesVtable>::receive(|out| (locator.vtable().connect_server)(locator.as_raw(), namespace.0, null(), null(), null(), WBEM_FLAG_CONNECT_USE_MAX_WAIT, null(), null_mut(), out), "Connecting to the TPM WMI namespace", print_errors) }?;

    let status = unsafe { CoSetProxyBlanket(services.as_raw(), RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE, null(), RPC_C_AUTHN_LEVEL_PKT_PRIVACY, RPC_C_IMP_LEVEL_IMPERSONATE, null(), EOAC_NONE as u32) };
    check_hresult(status, "Setting TPM WMI proxy authentication", print_errors)?;

    let class_name = unsafe { Bstr::allocate(TPM_CLASS, "Allocating the TPM WMI class name", print_errors) }?;
    let flags = WBEM_FLAG_RETURN_IMMEDIATELY | WBEM_FLAG_FORWARD_ONLY;
    let instances = unsafe { ComPtr::<WbemEnumeratorVtable>::receive(|out| (services.vtable().create_instance_enum)(services.as_raw(), class_name.0, flags, null_mut(), out), "Enumerating Win32_Tpm instances", print_errors) }?;

    let context = "Reading the Win32_Tpm instance";
    let mut instance = ComPtr::<WbemObjectVtable>(null_mut());
    let mut returned = 0;
    let status = unsafe { (instances.vtable().next)(instances.as_raw(), TPM_ENUM_TIMEOUT_MS, 1, instance.out(), &mut returned) };
    check_hresult(status, context, print_errors)?;

    if status == WBEM_S_FALSE && returned == 0
    {
        return Ok(None);
    }

    if status == WBEM_S_TIMEDOUT && returned == 0
    {
        return Err(report_error(io::ErrorKind::TimedOut, "Timed out waiting for the TPM WMI provider", context, print_errors));
    }

    if returned != 1 || instance.0.is_null()
    {
        return Err(report_error(io::ErrorKind::InvalidData, "WMI did not return a valid TPM instance", context, print_errors));
    }

    let enabled_context = "Reading Win32_Tpm.IsEnabled_InitialValue";
    let mut enabled = WmiValue(VARIANT::default());
    let status = unsafe { (instance.vtable().get)(instance.as_raw(), TPM_ENABLED_PROPERTY, 0, &mut enabled.0, null_mut(), null_mut()) };
    check_hresult(status, enabled_context, print_errors)?;

    let value = unsafe { enabled.0.Anonymous.Anonymous };

    if value.vt != VT_BOOL
    {
        return Err(report_error(io::ErrorKind::InvalidData, "TPM enabled state must be a boolean", enabled_context, print_errors));
    }

    match unsafe { value.Anonymous.boolVal }
    {
        VARIANT_FALSE => Ok(Some(false)),
        VARIANT_TRUE => Ok(Some(true)),
        _ => Err(report_error(io::ErrorKind::InvalidData, "TPM enabled state has an invalid boolean value", enabled_context, print_errors)),
    }
}


/// Returns the specification family of the TPM visible to Windows TPM Base Services.
/// SAFETY: TBS receives an initialized, writable TPM_DEVICE_INFO and its exact byte size.
pub fn query_tpm_version(print_errors: bool) -> io::Result<Option<TpmVersion>>
{
    let mut info = TPM_DEVICE_INFO {
        structVersion: TPM_VERSION_20,
        ..Default::default()
    };

    let status = unsafe { Tbsi_GetDeviceInfo(size_of::<TPM_DEVICE_INFO>() as u32, (&mut info as *mut TPM_DEVICE_INFO).cast()) };
    if status == TBS_E_TPM_NOT_FOUND as u32
    {
        return Ok(None);
    }

    if status != TBS_SUCCESS
    {
        return Err(report_error(io::ErrorKind::Other, format!("TPM Base Services returned 0x{status:08X}"), "Querying TPM version", print_errors));
    }

    let version = match info.tpmVersion
    {
        TPM_VERSION_12 => TpmVersion::V1_2,
        TPM_VERSION_20 => TpmVersion::V2_0,
        other => TpmVersion::Unknown(other),
    };

    Ok(Some(version))
}


/// Returns the hypervisor-present bit exposed to the running x64 client.
/// SAFETY: CPUID and its feature leaf are available on x64.
#[allow(unused_unsafe, reason = "The x64 CPUID intrinsic was unsafe on the minimum supported Rust version.")]
pub fn is_hypervisor_present() -> bool
{
    unsafe { __cpuid(CPUID_FEATURES) }.ecx & CPUID_HYPERVISOR_PRESENT != 0
}


/// Returns registered antivirus products with their protection states and available product GUIDs.
/// SAFETY: COM is live for every call, each SDK interface has its matching vtable, and returned
/// BSTRs and interfaces are owned by local guards.
pub fn query_antimalware_providers(print_errors: bool) -> io::Result<Vec<AntimalwareProvider>>
{
    let category = WSC_SECURITY_PROVIDER_ANTIVIRUS as u32;
    let mut health = 0;
    let context = "Checking Windows Security Center availability";
    let status = unsafe { WscGetSecurityProviderHealth(category, &mut health) };
    if status == S_FALSE
    {
        return Err(handle_win32_error(ERROR_SERVICE_NOT_ACTIVE, context, print_errors));
    }

    check_hresult(status, context, print_errors)?;

    let _apartment = ComApartment::initialize(print_errors)?;
    let list = unsafe { ComPtr::<WscProductListVtable>::receive(|out| CoCreateInstance(&WSCProductList, null_mut(), CLSCTX_INPROC_SERVER, &IID_WSC_PRODUCT_LIST, out), "Creating the Security Center product list", print_errors) }?;
    let status = unsafe { (list.vtable().initialize)(list.as_raw(), category) };
    check_hresult(status, "Initializing the Security Center antivirus list", print_errors)?;

    let mut count = -1;
    let context = "Counting Security Center antivirus products";
    let status = unsafe { (list.vtable().get_count)(list.as_raw(), &mut count) };
    check_hresult(status, context, print_errors)?;

    if count < 0
    {
        return Err(report_error(io::ErrorKind::InvalidData, "Security Center returned an invalid product count", context, print_errors));
    }

    let mut providers = Vec::new();
    providers.try_reserve_exact(count as usize).map_err(|_| report_error(io::ErrorKind::OutOfMemory, "Could not allocate antivirus provider list", context, print_errors))?;

    for index in 0..count as u32
    {
        let product = unsafe { ComPtr::<WscProductVtable>::receive(|out| (list.vtable().get_item)(list.as_raw(), index, out), "Opening a Security Center antivirus product", print_errors) }?;
        let mut name = Bstr(null());
        let name_context = "Reading the Security Center antivirus product name";
        let status = unsafe { (product.vtable().get_product_name)(product.as_raw(), &mut name.0) };
        check_hresult(status, name_context, print_errors)?;

        let name_text = unsafe { copy_bstr(name.0) };
        if name_text.is_empty()
        {
            return Err(report_error(io::ErrorKind::InvalidData, "Security Center returned an empty product name", name_context, print_errors));
        }

        let mut state = -1;
        let status = unsafe { (product.vtable().get_product_state)(product.as_raw(), &mut state) };
        check_hresult(status, "Reading the Security Center antivirus product state", print_errors)?;

        let state = match state
        {
            WSC_SECURITY_PRODUCT_STATE_ON => AntimalwareState::On,
            WSC_SECURITY_PRODUCT_STATE_OFF => AntimalwareState::Off,
            WSC_SECURITY_PRODUCT_STATE_SNOOZED => AntimalwareState::Snoozed,
            WSC_SECURITY_PRODUCT_STATE_EXPIRED => AntimalwareState::Expired,
            other => AntimalwareState::Unknown(other),
        };

        providers.push(AntimalwareProvider { name: name_text, state, vendor_id: None });
    }

    if providers.is_empty()
    {
        return Ok(providers);
    }

    let _ = attach_antimalware_product_guids(&mut providers, print_errors);

    Ok(providers)
}


/// Reads Windows Explorer SmartScreen configuration, giving machine policy precedence, without heap allocations on the success path.
/// SAFETY: Registry names are static, terminated UTF-16 and each registry read uses a sized stack output.
pub fn query_smartscreen_status(print_errors: bool) -> io::Result<SmartScreenStatus>
{
    let context = "Reading the SmartScreen machine policy";
    let mut setting_buffer = [0_u16; SMARTSCREEN_SETTING_MAX_UNITS];

    match unsafe { open_existing_registry_key(HKEY_LOCAL_MACHINE, SMARTSCREEN_POLICY_KEY, KEY_QUERY_VALUE, context, false) }
    {
        Ok(key) =>
        {
            let mut enabled = 0_u32;
            let mut size = size_of::<u32>() as u32;
            let status = unsafe { RegGetValueW(key.0, null(), SMARTSCREEN_POLICY_ENABLED, RRF_RT_REG_DWORD, null_mut(), (&mut enabled as *mut u32).cast(), &mut size) };

            if status == ERROR_SUCCESS
            {
                if size != size_of::<u32>() as u32 || enabled > 1
                {
                    return Err(report_error(io::ErrorKind::InvalidData, "EnableSmartScreen must be a DWORD of zero or one", context, print_errors));
                }

                let mode = if enabled == 0
                {
                    SmartScreenMode::Disabled
                }
                else
                {
                    let context = "Reading the SmartScreen policy level";
                    let setting_len = unsafe { read_registry_wide(&key, SMARTSCREEN_POLICY_LEVEL, &mut setting_buffer, context, print_errors) }?;
                    match setting_len
                    {
                        Some(length) if wide_eq_ignore_ascii_case(&setting_buffer[..length], b"Warn") => SmartScreenMode::Warn,
                        Some(length) if wide_eq_ignore_ascii_case(&setting_buffer[..length], b"Block") => SmartScreenMode::WarnAndPreventBypass,
                        None => SmartScreenMode::Enabled,
                        Some(_) => return Err(report_error(io::ErrorKind::InvalidData, "ShellSmartScreenLevel must be Warn or Block", context, print_errors)),
                    }
                };

                return Ok(SmartScreenStatus { mode, source: SmartScreenSource::MachinePolicy });
            }

            if !matches!(status, ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND)
            {
                return Err(handle_win32_error(status, context, print_errors));
            }
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) =>
        {
            let _ = handle_std_error(&error, context, print_errors);
            return Err(error);
        }
    }

    let context = "Reading the local Explorer SmartScreen setting";
    let key = unsafe { open_existing_registry_key(HKEY_LOCAL_MACHINE, SMARTSCREEN_EXPLORER_KEY, KEY_QUERY_VALUE, context, print_errors) }?;
    let setting_len = unsafe { read_registry_wide(&key, SMARTSCREEN_EXPLORER_SETTING, &mut setting_buffer, context, print_errors) }?;
    let mode = match setting_len
    {
        Some(length) if wide_eq_ignore_ascii_case(&setting_buffer[..length], b"Off") => SmartScreenMode::Disabled,
        Some(length) if wide_eq_ignore_ascii_case(&setting_buffer[..length], b"Warn") => SmartScreenMode::Warn,
        Some(length) if wide_eq_ignore_ascii_case(&setting_buffer[..length], b"Block") => SmartScreenMode::WarnAndPreventBypass,
        Some(length) if wide_eq_ignore_ascii_case(&setting_buffer[..length], b"RequireAdmin") => SmartScreenMode::RequireAdministrator,
        None => return Ok(SmartScreenStatus { mode: SmartScreenMode::Warn, source: SmartScreenSource::WindowsDefault }),
        Some(_) => return Err(report_error(io::ErrorKind::InvalidData, "Explorer returned an unrecognized SmartScreen setting", context, print_errors)),
    };

    Ok(SmartScreenStatus { mode, source: SmartScreenSource::LocalSetting })
}


/// Matches unique Security Center antivirus display names to inline ProductGuid registry subkeys without intermediate HashMap/String allocations.
/// SAFETY: The guard owns the opened key, and stack UTF-16 buffers are sized and NUL-terminated before Win32 calls.
fn attach_antimalware_product_guids(providers: &mut [AntimalwareProvider], print_errors: bool) -> io::Result<()>
{
    let context = "Reading Security Center antivirus registration GUIDs";
    let key = unsafe { open_existing_registry_key(HKEY_LOCAL_MACHINE, ANTIMALWARE_REGISTRATION_KEY, KEY_ENUMERATE_SUB_KEYS, context, print_errors) }?;
    let mut stack_matches = [GuidMatch::Unmatched; ANTIMALWARE_STACK_PROVIDERS];
    let mut heap_matches = Vec::new();
    let matches: &mut [GuidMatch] = if providers.len() <= stack_matches.len()
    {
        &mut stack_matches[..providers.len()]
    }
    else
    {
        heap_matches.try_reserve_exact(providers.len()).map_err(|_| report_error(io::ErrorKind::OutOfMemory, "Could not allocate antivirus GUID match states", context, print_errors))?;
        heap_matches.resize(providers.len(), GuidMatch::Unmatched);
        &mut heap_matches
    };

    for index in 0..providers.len()
    {
        for other in (index + 1)..providers.len()
        {
            if providers[index].name == providers[other].name
            {
                matches[index] = GuidMatch::Ambiguous;
                matches[other] = GuidMatch::Ambiguous;
            }
        }
    }

    let mut subkey = [0_u16; REGISTRY_KEY_NAME_MAX_UNITS];
    let mut display_name = [0_u16; ANTIMALWARE_DISPLAY_NAME_MAX_UNITS];

    for index in 0..
    {
        let mut length = subkey.len() as u32;
        let status = unsafe { RegEnumKeyExW(key.0, index, subkey.as_mut_ptr(), &mut length, null(), null_mut(), null_mut(), null_mut()) };
        match status
        {
            ERROR_NO_MORE_ITEMS => break,
            ERROR_SUCCESS => {}
            other => return Err(handle_win32_error(other, context, print_errors)),
        }

        let length = length as usize;
        if length >= subkey.len()
        {
            return Err(report_error(io::ErrorKind::InvalidData, "Security Center returned an invalid registration key length", context, print_errors));
        }

        subkey[length] = 0;
        let mut raw_guid = GUID::default();
        if unsafe { IIDFromString(subkey.as_ptr(), &mut raw_guid) } < 0
        {
            continue;
        }

        let product_key = match unsafe { open_existing_registry_key(key.0, subkey.as_ptr(), KEY_QUERY_VALUE, context, print_errors) }
        {
            Ok(product_key) => product_key,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error),
        };

        let Some(name_length) = unsafe { read_registry_wide(&product_key, ANTIMALWARE_DISPLAY_NAME, &mut display_name, context, print_errors) }? else
        {
            continue;
        };

        let guid = ProductGuid { data1: raw_guid.data1, data2: raw_guid.data2, data3: raw_guid.data3, data4: raw_guid.data4 };

        for (provider, slot) in providers.iter().zip(matches.iter_mut())
        {
            if *slot == GuidMatch::Ambiguous
            {
                continue;
            }

            if provider.name.encode_wide().eq(display_name[..name_length].iter().copied())
            {
                *slot = match *slot
                {
                    GuidMatch::Unmatched => GuidMatch::Unique(guid),
                    GuidMatch::Unique(_) | GuidMatch::Ambiguous => GuidMatch::Ambiguous,
                };
            }
        }
    }

    for (provider, slot) in providers.iter_mut().zip(matches.iter())
    {
        if let GuidMatch::Unique(guid) = *slot
        {
            provider.vendor_id = Some(guid);
        }
    }

    Ok(())
}


/// Reads a bounded REG_SZ value into a caller-supplied UTF-16 buffer without heap allocation, returning the unit count excluding NUL.
/// SAFETY: The caller supplies a readable, terminated UTF-16 value name and writable buffer slice.
unsafe fn read_registry_wide(key: &RegistryKey, name: PCWSTR, buffer: &mut [u16], context: &str, print_errors: bool) -> io::Result<Option<usize>>
{
    let mut size = size_of_val(buffer) as u32;
    let status = unsafe { RegGetValueW(key.0, null(), name, RRF_RT_REG_SZ, null_mut(), buffer.as_mut_ptr().cast(), &mut size) };

    match status
    {
        ERROR_SUCCESS => {}
        ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND => return Ok(None),
        other => return Err(handle_win32_error(other, context, print_errors)),
    }

    let length = size as usize / size_of::<u16>();
    if !size.is_multiple_of(size_of::<u16>() as u32) || !(2..=buffer.len()).contains(&length) || buffer[length - 1] != 0
    {
        return Err(report_error(io::ErrorKind::InvalidData, "Registry value must be a nonempty, terminated string", context, print_errors));
    }

    Ok(Some(length - 1))
}


/// Compares a UTF-16 slice against an ASCII byte literal case-insensitively without allocating.
fn wide_eq_ignore_ascii_case(wide: &[u16], ascii: &[u8]) -> bool
{
    wide.len() == ascii.len() && wide.iter().zip(ascii).all(|(&unit, &expected)| unit <= u16::from(u8::MAX) && (unit as u8).eq_ignore_ascii_case(&expected))
}


/// Copies exactly the UTF-16 code units in a borrowed BSTR into an owned string.
/// SAFETY: A non-null value must be a valid BSTR that remains live for this call.
unsafe fn copy_bstr(value: BSTR) -> OsString
{
    if value.is_null()
    {
        return OsString::new();
    }

    let wide = unsafe { std::slice::from_raw_parts(value, SysStringLen(value) as usize) };
    OsString::from_wide(wide)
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
        E_ACCESSDENIED | WBEM_E_ACCESS_DENIED => io::ErrorKind::PermissionDenied,
        E_OUTOFMEMORY => io::ErrorKind::OutOfMemory,
        REGDB_E_CLASSNOTREG => io::ErrorKind::Unsupported,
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

/// Tracks whether an antivirus display name matched zero, one, or multiple registry registrations.
#[derive(Clone, Copy, Eq, PartialEq)]
enum GuidMatch
{
    Unmatched,
    Unique(ProductGuid),
    Ambiguous,
}

/// Owns an opened registry key.
struct RegistryKey(HKEY);

impl Drop for RegistryKey
{
    /// SAFETY: The guard closes its owned key once.
    fn drop(&mut self)
    {
        unsafe { RegCloseKey(self.0) };
    }
}

/// Balances COM initialization on the calling thread when this query counted a new initialization.
struct ComApartment(bool);

impl ComApartment
{
    /// Uses the thread's existing apartment when it is initialized in a different mode.
    /// SAFETY: CoInitializeEx receives the required null reserved pointer.
    fn initialize(print_errors: bool) -> io::Result<Self>
    {
        let status = unsafe { CoInitializeEx(null(), COINIT_MULTITHREADED as u32) };
        if status == RPC_E_CHANGED_MODE
        {
            return Ok(Self(false));
        }

        check_hresult(status, "Initializing COM for machine security", print_errors)?;
        Ok(Self(true))
    }
}

impl Drop for ComApartment
{
    /// SAFETY: The guard stays on the acquiring thread and COM objects drop before it.
    fn drop(&mut self)
    {
        if self.0
        {
            unsafe { CoUninitialize() };
        }
    }
}

/// Owns a COM interface whose SDK vtable starts with the IUnknown methods.
struct ComPtr<V>(*mut *const V);

impl<V> ComPtr<V>
{
    /// Receives one owned COM reference from an output parameter.
    /// SAFETY: The call must leave the output null or set it to an owned interface with vtable V.
    unsafe fn receive(call: impl FnOnce(*mut *mut c_void) -> HRESULT, context: &str, print_errors: bool) -> io::Result<Self>
    {
        let mut interface = Self(null_mut());
        let status = call(interface.out());
        check_hresult(status, context, print_errors)?;

        if interface.0.is_null()
        {
            return Err(report_error(io::ErrorKind::InvalidData, "COM returned a null interface", context, print_errors));
        }

        Ok(interface)
    }


    fn as_raw(&self) -> *mut c_void
    {
        self.0.cast()
    }


    fn out(&mut self) -> *mut *mut c_void
    {
        (&mut self.0 as *mut *mut *const V).cast()
    }


    /// SAFETY: The caller must have a non-null interface with the expected vtable.
    unsafe fn vtable(&self) -> &V
    {
        unsafe { &**self.0 }
    }
}

impl<V> Drop for ComPtr<V>
{
    /// SAFETY: Any non-null interface owns one reference. Its IUnknown prefix implements Release.
    fn drop(&mut self)
    {
        if !self.0.is_null()
        {
            let base = unsafe { &*(*self.0).cast::<UnknownVtable>() };
            unsafe { (base.release)(self.as_raw()) };
        }
    }
}

/// Owns a string allocated with the Automation BSTR allocator.
struct Bstr(BSTR);

impl Bstr
{
    /// SAFETY: The caller must supply a readable, terminated UTF-16 string.
    unsafe fn allocate(text: PCWSTR, context: &str, print_errors: bool) -> io::Result<Self>
    {
        let value = unsafe { SysAllocString(text) };
        if value.is_null()
        {
            return Err(report_error(io::ErrorKind::OutOfMemory, "Could not allocate a BSTR", context, print_errors));
        }

        Ok(Self(value))
    }
}

impl Drop for Bstr
{
    /// SAFETY: SysFreeString accepts a null BSTR and frees a live BSTR once.
    fn drop(&mut self)
    {
        unsafe { SysFreeString(self.0) };
    }
}

/// Owns the value written into a zero-initialized VARIANT by WMI.
struct WmiValue(VARIANT);

impl Drop for WmiValue
{
    /// SAFETY: The VARIANT is empty or holds the value from IWbemClassObject::Get.
    fn drop(&mut self)
    {
        unsafe { VariantClear(&mut self.0) };
    }
}

/// Windows SDK ABI prefixes through the last method used by each collector.
#[repr(C)]
struct UnknownVtable
{
    query_interface_and_add_ref: [usize; 2],
    release: unsafe extern "system" fn(*mut c_void) -> u32,
}

#[repr(C)]
struct WbemLocatorVtable
{
    base: UnknownVtable,
    connect_server: unsafe extern "system" fn(*mut c_void, BSTR, BSTR, BSTR, BSTR, i32, BSTR, *mut c_void, *mut *mut c_void) -> HRESULT,
}

#[repr(C)]
struct WbemServicesVtable
{
    base: UnknownVtable,
    open_namespace_through_delete_instance_async: [usize; 15],
    create_instance_enum: unsafe extern "system" fn(*mut c_void, BSTR, i32, *mut c_void, *mut *mut c_void) -> HRESULT,
}

#[repr(C)]
struct WbemEnumeratorVtable
{
    base: UnknownVtable,
    reset: usize,
    next: unsafe extern "system" fn(*mut c_void, i32, u32, *mut *mut c_void, *mut u32) -> HRESULT,
}

#[repr(C)]
struct WbemObjectVtable
{
    base: UnknownVtable,
    get_qualifier_set: usize,
    get: unsafe extern "system" fn(*mut c_void, PCWSTR, i32, *mut VARIANT, *mut i32, *mut i32) -> HRESULT,
}

#[repr(C)]
struct WscProductListVtable
{
    base: UnknownVtable,
    dispatch_methods: [usize; 4],
    initialize: unsafe extern "system" fn(*mut c_void, u32) -> HRESULT,
    get_count: unsafe extern "system" fn(*mut c_void, *mut i32) -> HRESULT,
    get_item: unsafe extern "system" fn(*mut c_void, u32, *mut *mut c_void) -> HRESULT,
}

#[repr(C)]
struct WscProductVtable
{
    base: UnknownVtable,
    dispatch_methods: [usize; 4],
    get_product_name: unsafe extern "system" fn(*mut c_void, *mut BSTR) -> HRESULT,
    get_product_state: unsafe extern "system" fn(*mut c_void, *mut i32) -> HRESULT,
}


/// Checks the missing-key error using a read-only lookup under HKLM\SOFTWARE.
/// SAFETY: Both registry paths are static, nonempty UTF-16 strings with terminators.
#[cfg(test)]
#[test]
fn registry_open_reports_missing_key()
{
    use windows_sys::core::w;

    let context = "Checking an existing registry key";
    let key = unsafe { open_existing_registry_key(HKEY_LOCAL_MACHINE, w!("SOFTWARE"), KEY_ENUMERATE_SUB_KEYS, context, false) }.expect("HKLM\\SOFTWARE should be readable");

    let context = "Checking a missing registry key";
    let result = unsafe { open_existing_registry_key(key.0, w!("RosaryEDR-Missing-Key-006B1CAF-E8A7-4132-BA46-FAB0388F47A6"), KEY_QUERY_VALUE, context, false) };

    let Err(error) = result else
    {
        panic!("The test subkey should be absent");
    };

    assert_eq!(error.kind(), io::ErrorKind::NotFound);
    assert_eq!(error.to_string(), "Failed to find key");
}


/// Verifies that the subkey exists and returns an owned handle with the requested access.
/// SAFETY: The caller supplies a live root key and a nonempty, readable, terminated UTF-16 subkey path.
unsafe fn open_existing_registry_key(root: HKEY, path: PCWSTR, access: REG_SAM_FLAGS, context: &str, print_errors: bool) -> io::Result<RegistryKey>
{
    let mut key = null_mut();
    let status = unsafe { RegOpenKeyExW(root, path, 0, access, &mut key) };
    match status
    {
        ERROR_SUCCESS => Ok(RegistryKey(key)),
        ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND => Err(report_error(io::ErrorKind::NotFound, REG_KEY_IS_NOT_HERE_BRO, context, print_errors)),
        other => Err(handle_win32_error(other, context, print_errors)),
    }
}
