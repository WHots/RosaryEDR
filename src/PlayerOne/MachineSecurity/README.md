# Client machine security

`PlayerOne/MachineSecurity` collects read-only Windows security status for the local client. Call `machine_security::collect_machine_security(print_errors)` for an owned snapshot or use the individual functions in `machine_security::helpers`. The caller controls the snapshot's lifetime. Each call reads the current Windows view. The ETW entry point starts the process monitor independently.

| Snapshot field | Standalone helper | Returned data |
| --- | --- | --- |
| `secure_boot` | `query_secure_boot(print_errors)` | `Enabled` or `Disabled` from Windows' `UEFISecureBootEnabled` registry value for a UEFI boot, or `LegacyBios` when Windows booted in BIOS mode. A missing or invalid value on UEFI is a query error. |
| `windows_version` | `query_windows_version(print_errors)` | `WindowsVersion { major, minor, build }` from `RtlGetVersion`. Use the build number to distinguish Windows releases sharing the same major and minor numbers. |
| `tpm` | `query_tpm_status(print_errors)` | `TpmStatus { enabled, version }` with independent results. `query_tpm_enabled` reads the state when WMI instantiated `Win32_Tpm`. It returns `Ok(None)` when WMI exposes zero TPM instances. `query_tpm_version` uses TPM Base Services and returns `V1_2`, `V2_0`, or `Unknown(raw_version)` for a visible device. It returns `Ok(None)` when TPM Base Services finds no compatible TPM. |
| `hypervisor_present` | `is_hypervisor_present()` | The x64 hypervisor-present bit exposed to Windows. It can be set on a physical Windows host running Hyper-V or virtualization-based security. A clear bit means the processor interface reports no hypervisor. |
| `antimalware_providers` | `query_antimalware_providers(print_errors)` | An owned list of Windows Security Center antivirus registrations. Each `AntimalwareProvider` has a UTF-16-preserving `name`, a `Copy` `state` (`On`, `Off`, `Snoozed`, `Expired`, or `Unknown(raw_state)`), and an inline `Copy` `vendor_id()` (`Option<ProductGuid>`). `On` identifies actively protecting products as reported by Windows Security Center. A successful empty list means Windows Security Center reported zero registrations. |
| `smartscreen` | `query_smartscreen_status(print_errors)` | `SmartScreenStatus { mode, source }` (`Copy`, zero Rust heap allocations on the success path) for Windows Explorer's **Check apps and files** feature. |

Each fallible query carries its own `io::Result`. `print_errors` controls diagnostics through `ErrorHandle`. The TPM enabled-state query requires read access to the local `ROOT\CIMV2\Security\MicrosoftTpm` WMI namespace. Firmware settings can hide a TPM from Windows. Antivirus collection requires Windows Security Center, which Microsoft supports on Windows client editions. An unavailable service or a failed query is surfaced as an error.

Registry queries open each key with the required read access before reading values or enumerating subkeys. A missing required key returns a `NotFound` error with the message `Failed to find key`. Other open failures retain their Win32 error codes.

```rust
use crate::machine_security::{AntimalwareState, collect_machine_security};

let status = collect_machine_security(false);

if let Ok(providers) = &status.antimalware_providers
{
    for provider in providers.iter().filter(|provider| provider.state == AntimalwareState::On)
    {
        println!("{}", provider.name.to_string_lossy());
        if let Some(id) = provider.vendor_id()
        {
            println!("Antimalware Vendor ID: {id}");
        }
    }
}

if let Ok(smartscreen) = status.smartscreen
{
    println!("SmartScreen: {:?} ({:?})", smartscreen.mode, smartscreen.source);
}
```

## Example snapshot output

Print the full snapshot returned by `collect_machine_security` with Rust's pretty debug formatting.

```rust
let status = crate::machine_security::collect_machine_security(false);
println!("{status:#?}");
```

This example uses a sample antivirus registration GUID. Values depend on the local machine.

```text
MachineSecurity {
    secure_boot: Ok(
        Enabled,
    ),
    windows_version: Ok(
        WindowsVersion {
            major: 10,
            minor: 0,
            build: 26100,
        },
    ),
    tpm: TpmStatus {
        enabled: Ok(
            Some(
                true,
            ),
        ),
        version: Ok(
            Some(
                V2_0,
            ),
        ),
    },
    hypervisor_present: false,
    antimalware_providers: Ok(
        [
            AntimalwareProvider {
                name: "Microsoft Defender Antivirus",
                state: On,
                vendor_id: Some(
                    {11111111-2222-4333-8444-555555555555},
                ),
            },
        ],
    ),
    smartscreen: Ok(
        SmartScreenStatus {
            mode: Warn,
            source: WindowsDefault,
        },
    ),
}
```

## Antimalware vendor ID

`AntimalwareProvider::vendor_id()` returns `Option<ProductGuid>` (`Copy`, 16-byte inline GUID with `Display`/`Debug` formatting) from the owned provider record without allocating a `String`. The collector matches each live Windows Security Center product by its exact display name to a GUID subkey under `HKLM\SOFTWARE\Microsoft\Security Center\Provider\Av` using stack UTF-16 buffers rather than intermediate maps/strings. The display name must be unique in both sources. Missing, ambiguous, or inaccessible metadata leaves the ID empty while the product name and protection state remain available. When `print_errors` is enabled, a missing registration key is reported as `Failed to find key`. The GUID identifies the Windows Security Center product registration.

## Microsoft Defender SmartScreen

The helper reads the machine's Explorer configuration. `MachinePolicy` takes precedence when the `EnableSmartScreen` policy value is present. A disabled policy returns `Disabled`. An enabled policy returns `Warn` or `WarnAndPreventBypass` from `ShellSmartScreenLevel`, or `Enabled` when the policy level is absent.

When the policy key or its `EnableSmartScreen` value is absent, `LocalSetting` reflects the machine's Explorer `SmartScreenEnabled` value. The supported modes are `Disabled`, `Warn`, `WarnAndPreventBypass`, and `RequireAdministrator`. When the Explorer key exists and its `SmartScreenEnabled` value is absent, the helper reports `Warn` with `WindowsDefault` based on Microsoft's documented default behavior. A missing Explorer key, access failures, and invalid values return errors. These results describe the registry configuration and documented default.

## Windows API references

- Secure Boot uses the Windows inventory registry value and boot firmware type. [Microsoft Secure Boot inventory script](https://support.microsoft.com/en-us/servicing/os/windows/2025/11/sample-secure-boot-inventory-data-collection-script), [GetFirmwareType](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-getfirmwaretype)
- OS version, TPM, and hypervisor state use Windows and x64 platform interfaces. [RtlGetVersion](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlgetversion), [Win32_Tpm](https://learn.microsoft.com/en-us/windows/win32/secprov/win32-tpm), [Tbsi_GetDeviceInfo](https://learn.microsoft.com/en-us/windows/win32/api/tbs/nf-tbs-tbsi_getdeviceinfo), [Hypervisor discovery](https://learn.microsoft.com/en-us/virtualization/hyper-v-on-windows/tlfs/feature-discovery#hypervisor-discovery)
- Windows Security Center lists providers and exposes their protection states. [IWSCProductList::Initialize](https://learn.microsoft.com/en-us/windows/win32/api/iwscapi/nf-iwscapi-iwscproductlist-initialize), [Product states](https://learn.microsoft.com/en-us/windows/win32/api/iwscapi/ne-iwscapi-wsc_security_product_state)
- Windows Explorer SmartScreen uses registry-backed application reputation settings. [Microsoft Defender SmartScreen settings](https://learn.microsoft.com/en-us/windows/security/operating-system-security/virus-and-threat-protection/microsoft-defender-smartscreen/available-settings), [Explorer policy and defaults](https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-admx-windowsexplorer#enablesmartscreen)
