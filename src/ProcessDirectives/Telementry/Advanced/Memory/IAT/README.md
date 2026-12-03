# Import Address Table telemetry

Scans the main executable's ordinary and RVA-based delay-load imports for caller-selected API names. The collector consumes an existing [MemoryData](../README.md#central-collection) snapshot and returns owned DLL/API groups, IAT-slot locations, and imports whose names could not be recovered.

This component is exposed as `crate::process_memory_tests::iat` under the current test-only declarations in [main.rs](../../../../../main.rs). ETW callbacks do not invoke it.

## Files

| File | Responsibility |
| --- | --- |
| [data.rs](data.rs) | Public `collect_import_data` entry point, selector validation, and owned result records. |
| [imports_diag.rs](imports_diag.rs) | PE32/PE32+ directory and thunk traversal, matching, counting, duplicate-slot detection, and unresolved imports. |
| [helpers.rs](helpers.rs) | Bounded ASCII import-name reads and checked IAT-slot file-offset mapping. |
| [../data.rs](../data.rs) | Shared process/image metadata collection and `MemoryData` ownership. |
| [../helpers.rs](../helpers.rs) | Image-relative bounds checking and shared exact native reads. |

## API and prerequisites

```rust
pub fn collect_import_data(handle: BorrowedHandle<'_>, data: &MemoryData, api_names: &[&str], print_errors: bool) -> io::Result<ImportScanResult>
```

- Pass a borrowed handle with `PROCESS_VM_READ` to the same process represented by `data`. The caller must keep the handle valid and associate it with the correct snapshot.
- Collect `data` through `collect_memory_data(handle, scan_size, print_errors)`, which requires `PROCESS_QUERY_INFORMATION | PROCESS_VM_READ` and successful full Generic collection, including desktop enumeration. The IAT scan reuses that metadata without repeating collection.
- Supply 1-4096 nonempty ASCII API names without embedded NULs, each shorter than 4096 bytes. Names match exactly and are case-sensitive, including `A`/`W` suffixes. Duplicate selectors do not multiply hits; the input count limit applies before deduplication.
- `print_errors` controls shared `ErrorHandle` diagnostics. Successful collection returns data without printing it.

`MemoryData.image.image_base_address`, `header`, `sections`, and `scan_size` supply the scan layout. The IAT parser does not walk `MemoryData.regions` or enumerate other modules. See [Memory](../README.md) for the snapshot's complete fields and collection behavior.

`scan_size = None` during Memory collection selects the main image's `SizeOfImage`; `Some(n)` selects the prefix `[image_base, image_base + n)`, where `n` must be nonzero and no larger than `SizeOfImage`. Setup metadata collection is independent of this prefix. Every required header, descriptor, name, lookup entry, and IAT slot must fit inside it. A prefix that cuts off required data fails the scan, even after earlier matches.

## Matching and traversal

The scanner rereads the DOS, NT/COFF, and relevant optional-header fields, checks the architecture and directory bounds, and compares PE magic, `SizeOfImage`, and `SizeOfHeaders` with the collected layout. It then visits ordinary imports (directory index 1), followed by delay imports (index 13), in descriptor and thunk order.

PE32 x86 images use 4-byte thunks; PE32+ x64 images use 8-byte thunks. Delay descriptors must use RVAs (`Attributes == 1`); legacy VA-based descriptors return `Unsupported`. Descriptors and lookup/address tables require their null terminators, and table RVAs must be aligned to the target pointer width. Repeated references to the same nonterminator IAT slot are rejected.

Named lookup entries are paired with IAT slots and compared with the selected APIs across all declared DLLs. Groups use ASCII case-insensitive DLL identity plus the exact API name. The first matching descriptor supplies the group's DLL spelling. Ordinary and delay-import hits can share a group; groups and locations retain first-encounter order. Traversal continues through the tables to collect all hits and unresolved entries.

An ordinal-only lookup produces an unresolved entry with `Some(ordinal)`. A missing lookup table produces unresolved entries with `ordinal = None`, using the IAT's null slot as the terminator. The scanner does not infer names from pointer targets or treat an absent lookup table as a named lookup table. Unresolved entries are retained regardless of the API selectors.

## Returned records

All four public records derive `Debug, Clone, PartialEq, Eq`. Counts measure distinct IAT slots, not API calls or execution frequency.

| Record.field | Type | Meaning |
| --- | --- | --- |
| `ImportScanResult.imports` | `Vec<ImportApiHits>` | Matching DLL/API groups in first-encounter order. |
| `ImportScanResult.total_hits` | `usize` | Sum of every group's `count`. |
| `ImportScanResult.entries_scanned` | `usize` | All visited nonterminator slots, including unmatched named imports and unresolved imports. |
| `ImportScanResult.unresolved` | `Vec<UnresolvedImport>` | Slots whose API names could not be established from lookup metadata. |
| `ImportScanResult.name_coverage_complete` | `bool` | True exactly when `unresolved` is empty; describes name coverage of the traversed tables. |
| `ImportApiHits.dll_name` | `String` | Declared DLL identity, preserving its first matching descriptor's spelling. |
| `ImportApiHits.api_name` | `String` | Exact matched API name. |
| `ImportApiHits.count` | `usize` | Equals `locations.len()`. |
| `ImportApiHits.locations` | `Vec<ImportLocation>` | Matching ordinary/delay slots in traversal order. |
| `ImportLocation.va` | `usize` | Remote address of the IAT slot itself. |
| `ImportLocation.rva` | `u32` | Slot address relative to the main image base. |
| `ImportLocation.file_offset` | `Option<u64>` | Header-declared file offset when the entire slot has unambiguous file backing; otherwise `None`. |
| `ImportLocation.target_va` | `usize` | Pointer value sampled from the slot; it may be zero or a delay-load thunk address. |
| `ImportLocation.delay_loaded` | `bool` | True for a delay-import-table slot; does not indicate whether runtime resolution has occurred. |
| `UnresolvedImport.dll_name` | `String` | DLL declaring the unresolved slot. |
| `UnresolvedImport.ordinal` | `Option<u16>` | `Some(ordinal)` for ordinal-only imports; `None` when the lookup table is absent. |
| `UnresolvedImport.location` | `ImportLocation` | Slot location and sampled target pointer. |

`va`, `rva`, and `file_offset` locate the stored import pointer; `target_va` is the value read from it. None of these remote addresses may be dereferenced locally.

For a slot wholly within headers, the file offset equals its RVA. For a fully backed section slot, it is `PointerToRawData + (rva - section.VirtualAddress)`. Virtual-only or partially backed slots return `None`; overlapping header/section mappings return an error when mapping a returned slot. File offsets are calculated for matching and unresolved slots. They describe the supplied PE layout; the scanner does not read or verify the executable on disk.

## Bounds, memory, and lifetime

| Limit | Value | Scope |
| --- | --- | --- |
| API selectors | 1-4096 | Input list before deduplication. |
| Selector length | 1-4095 bytes | ASCII without embedded NULs. |
| Import descriptors | 4096 including the null terminator | Independently for each directory. |
| Import slots | 65,536 nonterminator entries | Combined ordinary and delay tables, including unmatched and unresolved slots. |
| DLL/API import strings | 4096 bytes including the terminating NUL | Nonempty ASCII names read in at most 64-byte chunks, bounded by the remaining scan prefix and 4 KiB page boundary. |

The parser reads needed metadata into small buffers through Memory's exact reader, backed by cached `NtReadVirtualMemory`. It does not copy an entire region, image, or process. Import-name strings allocate while parsing; selector sets, duplicate-slot tracking, grouping maps, and returned vectors grow within the traversal limits. Memory's streaming chunk/overlap constants govern region streaming, not these fixed-size IAT metadata reads or result storage.

Temporary strings, lookup sets/maps, and buffers are dropped on completion or failure. Returned records own their strings and vectors and can outlive the borrowed process handle. The caller retains ownership of both the handle and `MemoryData` and can reuse the snapshot with different selector lists.

Neither metadata collection nor import scanning is atomic. Headers, tables, pointers, and mappings can change between reads; the current-header comparisons do not validate every retained section field or prevent later changes.

## Coverage and failures

A valid image without ordinary or delay imports returns an empty result with complete name coverage. A successful traversal can also return matching imports alongside unresolved entries; check `name_coverage_complete` before treating an absent name as a complete table-level negative result.

Runtime-resolved APIs outside these tables and imports belonging only to other modules are outside this scan. DLL forwarders and API-set aliases retain the names declared by the importing image. A named hit neither validates its pointer target nor proves that the API was called. This parser does not establish image authenticity or perform IAT-hook detection.

| Failure | Result |
| --- | --- |
| Invalid selector list or initial image bounds | `InvalidInput`. |
| Malformed/inconsistent headers or tables, missing terminators, invalid names, misalignment, repeated slots, exceeded traversal limits, ambiguous returned-slot mappings, or required bytes outside the prefix | `InvalidData`. |
| Delay descriptor attributes other than the supported RVA form | `Unsupported`. |
| Failed native read or native API resolution | Propagated error; NTSTATUS failures retain the native status and mapped Win32 code through `ErrorHandle`. |
| Successful native read with a short transfer | `UnexpectedEof`. |
| Failed fallible collection reservation | `OutOfMemory`. |

An error returns no partial `ImportScanResult`. Allocation errors reported by explicit fallible reservations are distinct from ordinary `String` cloning and other infallible allocations, which follow Rust's allocation-failure behavior. Diagnostic output follows `print_errors` without changing the returned result; see [ErrorHandle](../../../../../ErrorHandle/README.md) for native-error inspection.

## Usage and verification

From a test caller returning `std::io::Result<()>` with the current module declarations:

```rust
use std::os::windows::io::AsHandle;
use windows_sys::Win32::System::Threading::{PROCESS_QUERY_INFORMATION, PROCESS_VM_READ};

let handle = crate::process_handle_tests::open_process(std::process::id(), PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, true)?;
let data = crate::process_memory_tests::collect_memory_data(handle.as_handle(), None, true)?;
let imports = crate::process_memory_tests::iat::collect_import_data(handle.as_handle(), &data, &["VirtualAlloc", "VirtualProtect", "GetProcAddress"], true)?;
println!("{imports:#?}");
```

Use `Some(byte_count)` instead of `None` for a stricter image prefix. Keep the same process handle and reuse `data` for additional API lists while its snapshot remains suitable.

```powershell
cargo check --offline --tests
```

This compiles the current test-only integration. There are currently no automated tests in the IAT files; compilation does not exercise traversal. For live verification, run the example in a test caller with process query/read access and desktop enumeration available. Check group counts against `locations.len()`, `total_hits` against their sum, and `name_coverage_complete` against `unresolved.is_empty()`. PE32/WoW64, delay-load, ordinal/missing-lookup, malformed-table, and truncated-prefix behavior require dedicated fixtures or manual verification.
