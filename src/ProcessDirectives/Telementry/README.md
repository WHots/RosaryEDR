# Process telemetry

Windows x64 metadata from an already-open process. This README is the integration index; component READMEs own API, field, validation, and usage details.

| Component | Entry point | Returned data |
| --- | --- | --- |
| [Generic](Generic/README.md) | `Generic/data.rs::collect_process_data` | One owned `ProcessData` from nine queries, including `is_elevated`; every field/nested record is documented there. |
| [PE](PE/README.md) | `PE/helpers.rs`; `sections` and `signatures` submodules | Main-image address, marker/header checks, sections, exact byte matching. |
| [Advanced memory](Advanced/Memory/README.md) | `Advanced/Memory/data.rs::collect_memory_data` | Owned `MemoryData`: selected API import hits/counts, IAT-slot locations, and explicit unresolved imports. |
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
| `process_memory_tests` | `Advanced/Memory/data.rs`; exposes `helpers`, `imports_diag` |

Runtime starts the [ETW monitor](../../ETW/README.md). Telemetry is not invoked by process-start callbacks. PE results are separate from Generic's record.

## Advanced memory IAT scanner

The Memory component scans the main executable's ordinary and RVA-based delay-load Import Address Tables (IATs), pairing each slot with its import-name metadata. It matches supplied case-sensitive API names across imported DLLs and groups results by case-insensitive DLL identity plus exact API name. Duplicate selectors do not multiply counts. The reported DLL spelling comes from its first matching descriptor.

The scanner is compiled under `process_memory_tests`, following the existing telemetry integration. ETW callbacks do not invoke it.

### File responsibilities

| File | Responsibility |
| --- | --- |
| [helpers.rs](Advanced/Memory/helpers.rs) | Bounded reads, bounded ASCII names, checked IAT-slot file-offset mapping, and error reporting. |
| [imports_diag.rs](Advanced/Memory/imports_diag.rs) | PE32/PE32+ import-directory and thunk traversal, API matching, counting, duplicate-slot detection, and unresolved import collection. |
| [data.rs](Advanced/Memory/data.rs) | Public collector and owned result records; retains Generic/PE metadata through scanning and releases temporary state on return. |

### API and scan size

`collect_memory_data(handle: BorrowedHandle<'_>, api_names: &[&str], scan_size: Option<usize>, print_errors: bool) -> io::Result<MemoryData>`

- Requires `PROCESS_QUERY_INFORMATION | PROCESS_VM_READ`. The full Generic collection also requires desktop enumeration to succeed.
- Supply 1-4096 nonempty ASCII API names without embedded NULs, each shorter than 4096 bytes. Names are exact, including suffixes such as `A`/`W`.
- `None` scans import metadata within the main image's `SizeOfImage`. `Some(n)` limits import reads to `[image_base, image_base + n)`; zero or a value larger than `SizeOfImage` is invalid.
- Setup collects Generic/PE metadata before the import-read boundary is applied. During import traversal, every required header, descriptor, name, lookup entry, and IAT slot must fit the chosen prefix. A prefix cutting off required data returns an error, even after earlier matches.
- Reads target needed metadata in small buffers; the scanner does not allocate a whole-image copy. Limits are 4096 descriptors including the terminator per directory, 65,536 nonterminator slots across both directories, and 4096 bytes including NUL per name.
- `print_errors` controls `ErrorHandle` diagnostics. Success returns data without printing it.

### Collection and lifetime

1. [data.rs](Advanced/Memory/data.rs) calls [Generic/data.rs](Generic/data.rs)::`collect_process_data` once and retains the owned `ProcessData` for the operation. Generic failures retain that collector's existing behavior.
2. Existing [PE helpers](PE/helpers.rs) select the native or WoW64 main image and collect its size and [section layout](PE/sections.rs). The Generic PEB address alone is not the image base or size.
3. `imports_diag.rs` scans through the bounded reader in `helpers.rs`, which reuses PE's crate-visible `read_process_bytes` and the cached native memory-read API. It checks the current header layout against the collected optional-header fields.
4. `data.rs` returns owned matches and scan metadata. The full Generic record, PE sections, lookup maps, and temporary buffers are released at completion or on failure. The caller retains ownership of the borrowed process handle.

### Returned records

All records below support `Debug, Clone, PartialEq, Eq` and can outlive the process handle. Counts measure distinct matching IAT slots. They do not measure execution frequency.

| Record.field | Type | Meaning |
| --- | --- | --- |
| `MemoryData.process_id` | `usize` | PID from retained Generic metadata. |
| `MemoryData.image_base_address` | `usize` | Actual main-image base selected through the native/WoW64 PEB. |
| `MemoryData.image_size` | `u32` | Collected `SizeOfImage`. |
| `MemoryData.scan_size` | `usize` | Import-read prefix length starting at the image base. |
| `MemoryData.is_wow64` | `bool` | Whether discovery selected the WoW64 image. |
| `MemoryData.scan` | `ImportScanResult` | Matches, traversal counts, and unresolved names. |
| `ImportScanResult.imports` | `Vec<ImportApiHits>` | Matched DLL/API groups in first-encounter order. |
| `ImportScanResult.total_hits` | `usize` | Sum of all group counts. |
| `ImportScanResult.entries_scanned` | `usize` | All visited nonterminator slots, including unmatched and unresolved imports. |
| `ImportScanResult.unresolved` | `Vec<UnresolvedImport>` | Slots whose API names could not be recovered from the lookup metadata. |
| `ImportScanResult.name_coverage_complete` | `bool` | True when `unresolved` is empty; describes name coverage of the scanned tables. |
| `ImportApiHits.dll_name` | `String` | Imported DLL identity, preserving the first matching descriptor's spelling. |
| `ImportApiHits.api_name` | `String` | Exact matched import name. |
| `ImportApiHits.count` | `usize` | Equals `locations.len()`; ordinary and delay slots share the group. |
| `ImportApiHits.locations` | `Vec<ImportLocation>` | Every matching slot in traversal order. |
| `ImportLocation.va` | `usize` | Remote address of the IAT slot. |
| `ImportLocation.rva` | `u32` | Slot address minus the main image base. |
| `ImportLocation.file_offset` | `Option<u64>` | Offset derived from PE headers/sections, or `None` without complete file backing. |
| `ImportLocation.target_va` | `usize` | Pointer value sampled from the slot; it can be zero or a delay-load thunk address. |
| `ImportLocation.delay_loaded` | `bool` | True when the slot belongs to a delay-import table; does not indicate whether resolution has run. |
| `UnresolvedImport.dll_name` | `String` | DLL declaring the unresolved slot. |
| `UnresolvedImport.ordinal` | `Option<u16>` | `Some(ordinal)` for an ordinal-only lookup; `None` when the lookup table is absent. |
| `UnresolvedImport.location` | `ImportLocation` | Slot location and sampled pointer value. |

Slot VA/RVA/file offset identify where the import pointer resides. For a fully file-backed section slot, the offset is `PointerToRawData + (rva - section.VirtualAddress)`; a slot wholly within headers maps by RVA. Virtual-only or partially backed slots have `None`. Overlapping mappings return an error. File offsets describe the header-declared layout; the on-disk executable is not read or verified.

### Coverage and failures

Named imports use lookup metadata paired with IAT slots. Ordinal-only imports and absent lookup tables produce `unresolved` entries and `name_coverage_complete = false`, while identified matches remain available. There is no export-address guessing. DLL forwarders/API-set aliases retain the DLL and API names declared by the importing image.

Both PE32 and PE32+ ordinary imports and RVA-based delay imports are supported. Legacy VA-based delay descriptors return `Unsupported`. A valid image with no imports returns an empty result with complete name coverage. Runtime-resolved APIs outside these tables and imports belonging only to other modules fall outside this scan. A named hit does not verify the slot's pointer target or establish that the process called the API.

Malformed headers, missing terminators, duplicate IAT-slot references, exceeded limits, ambiguous file mappings, or required data outside the scan prefix return `InvalidData`. Invalid selectors/size return `InvalidInput`; failed reads preserve the native error, successful short reads return `UnexpectedEof`, and fallible buffer reservations report `OutOfMemory`. An error returns no partial result. Process memory can change between reads; collection is not atomic.

The parser follows Microsoft's [PE format specification](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format).

### Example and verification

From a test or caller with the current module declarations:

```rust
use std::os::windows::io::AsHandle;
use windows_sys::Win32::System::Threading::{PROCESS_QUERY_INFORMATION, PROCESS_VM_READ};

let handle = crate::process_handle_tests::open_process(std::process::id(), PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, true)?;
let data = crate::process_memory_tests::collect_memory_data(handle.as_handle(), &["VirtualAlloc", "VirtualProtect", "GetProcAddress"], None, true)?;
println!("{data:#?}");
```

Use `Some(byte_count)` to set a stricter prefix size. `cargo test --offline process_memory_tests` covers PE32/PE32+ fixtures, ordinary/delay imports, duplicate selectors, unresolved slots, malformed/truncated tables, file-offset mapping, overflow, invalid requests, denied access, and a live current-process scan that retains results after closing its handle. The live collection test requires desktop enumeration access; live WoW64/delay-load processes require separate manual verification.

## Shared usage

Obtain an `OwnedHandle` through `open_process`, import `std::os::windows::io::AsHandle`, and pass `handle.as_handle()`. Queries borrow the handle; returned records own their data and can outlive it. Remote addresses and numeric HWNDs are snapshots, not owned resources or locally dereferenceable pointers.

| Operation | Process access |
| --- | --- |
| Full Generic record | `PROCESS_QUERY_INFORMATION \| PROCESS_VM_READ` |
| Standalone primary-token account, elevation, privileges, handle counts | `PROCESS_QUERY_INFORMATION` |
| Basic process/protection/windows | `PROCESS_QUERY_INFORMATION` or `PROCESS_QUERY_LIMITED_INFORMATION` |
| PEB-based PE discovery or process parameters | Query access plus `PROCESS_VM_READ` |
| PE headers/sections at known base | `PROCESS_VM_READ` |
| Signature matching on local bytes | No handle. |

`print_errors = true` reports to stderr; `false` suppresses reporting. Successful queries do not print automatically. `helpers::is_process_elevated` returns a plain boolean: `true` for an elevated primary token, `false` for an unelevated token or a query failure. The same fallback applies to `ProcessData.is_elevated`. Account-name resolution can succeed with SID plus empty name strings; other collection failures return the first error without partial data.

Native failures retain original NTSTATUS plus mapped Win32 code; inspect `error.get_ref().and_then(|e| e.downcast_ref::<crate::error_handle::NtStatusError>())`. Win32 errors use `raw_os_error()`.

## Verification

```powershell
cargo check --tests
cargo test process_elevation
cargo test process_account -- --nocapture
```

The elevation tests compare the current process with the Win32 token query and check the false fallback for insufficient process access. The account tests check SID identity, access denial, and owned complete-record retention. Full collection needs desktop enumeration access; a sandbox can prevent it. PE currently has no folder-local automated tests; its guide includes a current-process example. All queries are non-atomic snapshots of mutable target state.
