# Process telemetry

Windows x64 metadata from an already-open process. This README is the integration index; component READMEs own API, field, validation, and usage details.

| Component | Entry point | Returned data |
| --- | --- | --- |
| [Generic](Generic/README.md) | `Generic/data.rs::collect_process_data` | One owned `ProcessData` from eight queries; every field/nested record is documented there. |
| [PE](PE/README.md) | `PE/helpers.rs`; `sections` and `signatures` submodules | Main-image address, marker/header checks, sections, exact byte matching. |
| [Handles](../handle.rs) | `open_process` | Owned non-inheritable process handle; [contract](../../../README.md#process-handles). |
| [Imports](../imports.rs) | `process_apis` | Cached typed `NtReadVirtualMemory`; [contract](../../../README.md#native-imports). |
| [Errors](../../ErrorHandle/README.md) | Shared handlers | Rust/Win32/NTSTATUS reporting and preserved native codes. |

## Current integration

[src/main.rs](../../main.rs) declares these only under `#[cfg(test)]`:

| Crate module | Source |
| --- | --- |
| `process_handle_tests` | `ProcessDirectives/handle.rs` |
| `process_imports` | `ProcessDirectives/imports.rs` |
| `process_telemetry_tests` | `Generic/data.rs`; exposes `helpers`, `handle_objects`, `window_objects` |
| `process_pe_tests` | `PE/helpers.rs`; exposes `sections`, `signatures` |

Runtime starts the [ETW monitor](../../ETW/README.md). Telemetry is not invoked by process-start callbacks. PE results are separate from Generic's record.

## Shared usage

Obtain an `OwnedHandle` through `open_process`, import `std::os::windows::io::AsHandle`, and pass `handle.as_handle()`. Queries borrow the handle; returned records own their data and can outlive it. Remote addresses and numeric HWNDs are snapshots, not owned resources or locally dereferenceable pointers.

| Operation | Process access |
| --- | --- |
| Full Generic record | `PROCESS_QUERY_INFORMATION \| PROCESS_VM_READ` |
| Standalone primary-token account, privileges, handle counts | `PROCESS_QUERY_INFORMATION` |
| Basic process/protection/windows | `PROCESS_QUERY_INFORMATION` or `PROCESS_QUERY_LIMITED_INFORMATION` |
| PEB-based PE discovery or process parameters | Query access plus `PROCESS_VM_READ` |
| PE headers/sections at known base | `PROCESS_VM_READ` |
| Signature matching on local bytes | No handle. |

`print_errors = true` reports to stderr; `false` preserves returned errors without reporting. Successful queries do not print automatically. Account-name resolution can succeed with SID plus empty name strings; other collection failures return the first error without partial data.

Native failures retain original NTSTATUS plus mapped Win32 code; inspect `error.get_ref().and_then(|e| e.downcast_ref::<crate::error_handle::NtStatusError>())`. Win32 errors use `raw_os_error()`.

## Verification

```powershell
cargo check --tests
cargo test process_account -- --nocapture
```

The account tests check SID identity, access denial, and owned complete-record retention. Full collection needs desktop enumeration access; a sandbox can prevent it. PE currently has no folder-local automated tests; its guide includes a current-process example. All queries are non-atomic snapshots of mutable target state.
