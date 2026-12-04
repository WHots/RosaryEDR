# Generic process self-protections

`Protections/Generic` applies and verifies Windows kernel-enforced process mitigation policies on the running process via `SetProcessMitigationPolicy` and `GetProcessMitigationPolicy` to block common code- and DLL-injection vectors without a kernel driver.

Call `generic_protections::apply_process_protections(print_errors)` once early in startup, or call `generic_protections::query_process_protections(print_errors)` for a read-only snapshot of active flags. Individual apply/query helpers live in `generic_protections::helpers`.

## Files

| File | Role |
| --- | --- |
| [config.rs](config.rs) | Compile-time toggles for each policy and sub-flag, plus compile-time validation rejecting contradictory flag combinations. |
| [consts.rs](consts.rs) | Exact `winnt.h` bitmasks for `ProcessDynamicCodePolicy`, `ProcessSignaturePolicy`, and `ProcessExtensionPointDisablePolicy`. |
| [data.rs](data.rs) | `Copy` zero-allocation status/flag records (`ProcessProtectionStatus`, `PolicyStatus<T>`, `PolicyOutcome`, `DynamicCodeFlags`, `SignaturePolicyFlags`, `ExtensionPointFlags`) and central `apply_process_protections` / `query_process_protections` entry points. |
| [helpers.rs](helpers.rs) | Standalone `apply_*` and `query_*` wrappers around `SetProcessMitigationPolicy` and `GetProcessMitigationPolicy`. |

## Tunable policies ([config.rs](config.rs))

| Policy | Master toggle | Sub-flags (default) | Protection |
| --- | --- | --- | --- |
| `ProcessDynamicCodePolicy` (ACG) | `ENABLE_DYNAMIC_CODE_POLICY` (`true`) | `PROHIBIT_DYNAMIC_CODE` (`true`), `ALLOW_THREAD_OPT_OUT` (`false`), `ALLOW_REMOTE_DOWNGRADE` (`false`), `AUDIT_PROHIBIT_DYNAMIC_CODE` (`false`) | Blocks creating new dynamic executable memory (`RWX`/`RX`) or flipping `RW -> RX` inside the process. |
| `ProcessSignaturePolicy` | `ENABLE_SIGNATURE_POLICY` (`true`) | `MICROSOFT_SIGNED_ONLY` (`true`), `STORE_SIGNED_ONLY` (`false`), `MITIGATION_OPT_IN` (`false`), `AUDIT_MICROSOFT_SIGNED_ONLY` (`false`), `AUDIT_STORE_SIGNED_ONLY` (`false`) | Restricts dynamically loaded DLLs/images to trusted digital signatures (blocking unsigned DLL hijacking and `LoadLibrary` injection). |
| `ProcessExtensionPointDisablePolicy` | `ENABLE_EXTENSION_POINT_DISABLE_POLICY` (`true`) | `DISABLE_EXTENSION_POINTS` (`true`) | Disables legacy extension-point DLL injection (`AppInit_DLLs`, global `SetWindowsHookEx`, Winsock LSPs). |

## Returned status structure

Every policy returns a `Copy` `PolicyStatus<T>` with zero heap allocations:

| Field | Type | Meaning |
| --- | --- | --- |
| `enabled_in_config` | `bool` | Whether the policy's master toggle in `config.rs` was `true`. |
| `outcome` | `PolicyOutcome` | `Applied`, `Skipped`, `Queried`, or `Failed`. |
| `win32_status` | `u32` | `0` (`ERROR_SUCCESS`) on success/skip, or the exact Win32 error code captured from `GetLastError()` on failure. |
| `requested` | `T` | Decoded flags and `raw_flags` built from `config.rs`. |
| `active` | `Option<T>` | Live kernel-reported flags read back via `GetProcessMitigationPolicy(GetCurrentProcess(), ...)`. |

`status.all_succeeded()` checks that every policy succeeded or was intentionally skipped. `print_errors` controls reporting of failures through `ErrorHandle`.

```rust
use crate::generic_protections::apply_process_protections;

let status = apply_process_protections(true);

if !status.all_succeeded()
{
    eprintln!("One or more process mitigations failed: {status:#?}");
}
```

## Notes and limits

- **Irreversible per process:** Once enabled via `SetProcessMitigationPolicy`, ACG, binary signature, and extension-point restrictions remain locked for the lifetime of the process. Apply them early at startup after any required non-Microsoft DLLs are already loaded.
- **Compatibility testing:** Use the `AUDIT_*` flags in [config.rs](config.rs) (while turning off their matching enforcement flag) if you want Windows Event Log auditing before hard-blocking dynamic code or non-Microsoft DLLs.
- **No dynamic code / JIT inside this process:** Enabling `PROHIBIT_DYNAMIC_CODE` blocks any in-process JIT or dynamic executable allocations. Keep pure Rust/native code free of runtime code generation.

## Windows API references

- [SetProcessMitigationPolicy](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-setprocessmitigationpolicy)
- [GetProcessMitigationPolicy](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-getprocessmitigationpolicy)
- [PROCESS_MITIGATION_DYNAMIC_CODE_POLICY](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-process_mitigation_dynamic_code_policy)
- [PROCESS_MITIGATION_BINARY_SIGNATURE_POLICY](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-process_mitigation_binary_signature_policy)
- [PROCESS_MITIGATION_EXTENSION_POINT_DISABLE_POLICY](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-process_mitigation_extension_point_disable_policy)
