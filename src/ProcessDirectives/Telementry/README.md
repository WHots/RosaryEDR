# Process telemetry

Windows x64 metadata from an already-open process. This README is the integration index; component READMEs own API, field, validation, and usage details.

| Component | Entry point | Returned data |
| --- | --- | --- |
| [Generic](Generic/README.md) | `Generic/data.rs::collect_process_data` | One owned `ProcessData` from nine queries, including `is_elevated`; every field/nested record is documented there. |
| [PE](PE/README.md) | `PE/data.rs` | Main-image address, marker/header checks, sections, and exact byte matching. `PE/consts.rs` defines layout constants and signature bytes. |
| [Advanced memory](Advanced/Memory/README.md) | `Advanced/Memory/data.rs::collect_memory_data`; `query_memory_regions` for standalone ranges | Shared `MemoryData` with Generic/PE metadata and filtered committed `regions` (`MEM_PRIVATE`, `MEM_MAPPED`, `MEM_IMAGE`) controlled by `Memory/config.rs`, excluding `MEM_FREE`, `MEM_RESERVE`, `PAGE_NOACCESS`, `PAGE_GUARD`, `PAGE_NOCACHE`, and `PAGE_WRITECOMBINE`. Owns range selection, volatile-wiped `ScanScratch`, shared readers, and configurable streaming buffer limits in `Memory/consts.rs`. |
| [IAT](Advanced/Memory/IAT/README.md) | `Memory/iat::collect_import_data` | Consumes `MemoryData`; returns selected API import hits/counts, IAT-slot locations, and explicit unresolved imports. |
| [Signatures](Advanced/Signatures/README.md) | `Advanced/Signatures/data.rs::collect_signature_data` | Accepts a caller-selected `MemoryRegion`, starting offset, and reusable `SignatureSet`; compares streamed bytes against generic exact/masked arrays and returns owned region-relative matches. Optional IDA/x64dbg inputs normalize once; discovery and reads belong to Memory. |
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
| `process_pe_tests` | `PE/data.rs` exposes `consts`, `helpers`, `sections`, and `signatures` |
| `process_memory_tests` | `Advanced/Memory/data.rs`; exposes region toggles in `config`, configurable read limits in `consts`, shared `helpers` (including `ScanScratch`), and `iat` (`IAT/data.rs`) |
| `process_signature_tests` | `Advanced/Signatures/data.rs`; exports `SignatureSet` and exposes `consts`/`helpers` for generic pattern lists, reusable local matching, and Memory-provided region reads |

Runtime starts the [ETW monitor](../../ETW/README.md). Telemetry is not invoked by process-start callbacks. PE results are separate from Generic's record.

## Advanced memory IAT scanner

The [IAT guide](Advanced/Memory/IAT/README.md) owns the collector API, every returned field, matching rules, scan bounds, error behavior, usage, and verification. It scans the main executable's ordinary and RVA-based delay imports using a shared [MemoryData snapshot](Advanced/Memory/README.md#central-collection), returning selected API hits and explicit unresolved slots.

The scanner is exposed through `process_memory_tests::iat` in test builds. ETW callbacks do not invoke it. Memory owns discovery and exact reads; IAT owns import traversal and matching.

## Shared usage

Obtain an `OwnedHandle` through `open_process`, import `std::os::windows::io::AsHandle`, and pass `handle.as_handle()`. Queries borrow the handle; returned records own their data and can outlive it. Remote addresses and numeric HWNDs are snapshots, not owned resources or locally dereferenceable pointers.

| Operation | Process access |
| --- | --- |
| Full Generic record | `PROCESS_QUERY_INFORMATION \| PROCESS_VM_READ` |
| Standalone primary-token account, elevation, privileges, handle counts | `PROCESS_QUERY_INFORMATION` |
| Basic process/protection/windows | `PROCESS_QUERY_INFORMATION` or `PROCESS_QUERY_LIMITED_INFORMATION` |
| PEB-based PE discovery or process parameters | Query access plus `PROCESS_VM_READ` |
| PE headers/sections at known base | `PROCESS_VM_READ` |
| Full memory-region discovery | `PROCESS_QUERY_INFORMATION`; reads no page contents and requires no PE metadata. |
| Entry-point region selection from collected metadata | No new handle queries; belongs to Memory. |
| Selected-region signature scanning | `PROCESS_VM_READ`; region must be committed, readable, and unguarded. See [Signatures](Advanced/Signatures/README.md). |
| Signature matching on local bytes | No handle. |

`print_errors = true` reports to stderr; `false` suppresses reporting. Successful queries do not print automatically. `helpers::is_process_elevated` returns a plain boolean: `true` for an elevated primary token, `false` for an unelevated token or a query failure. The same fallback applies to `ProcessData.is_elevated`. Account-name resolution can succeed with SID plus empty name strings; other collection failures return the first error without partial data.

Native failures retain original NTSTATUS plus mapped Win32 code; inspect `error.get_ref().and_then(|e| e.downcast_ref::<crate::error_handle::NtStatusError>())`. Win32 errors use `raw_os_error()`.

## Verification

```powershell
cargo check --tests
cargo test process_elevation
cargo test process_account -- --nocapture
```

The elevation tests compare the current process with the Win32 token query and check the false fallback for insufficient process access. The account tests check SID identity, access denial, and owned complete-record retention. Full collection needs desktop enumeration access; a sandbox can prevent it. PE tests cover entry RVAs in PE32/PE32+ headers; Memory tests cover region classifications and the live region/entry-point handoff into Signatures. All queries are non-atomic snapshots of mutable target state.
