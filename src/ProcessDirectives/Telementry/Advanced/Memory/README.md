# Memory discovery and reads

Memory owns process-memory discovery, classification, entry-point range selection, and remote reads. [data.rs](data.rs) returns the shared `MemoryData` record with one process-wide `regions: Vec<MemoryRegion>`. Consumers select regions from that list and pass them to [Signatures](../Signatures/README.md) or other analysis code.

Contributor requirements for throughput, bounded memory, and performance validation are in [AGENTS.md](AGENTS.md).

## Files

| File | Role |
| --- | --- |
| [data.rs](data.rs) | Central `collect_memory_data` record, public `config`/`consts` modules, and `MemoryRegion`/`ScanScratch`/`query_memory_regions` exports. |
| [config.rs](config.rs) | Compile-time toggles for `MEM_PRIVATE`/`MEM_MAPPED`/`MEM_IMAGE` inclusion and per-type executable-only filtering. |
| [consts.rs](consts.rs) | Configurable streaming read size, retained-overlap limit, total buffer cap, and compile-time chunk validation. |
| [helpers.rs](helpers.rs) | Filtered memory-map walk, permission classification, `entry_point_region`, reusable volatile-wiped `ScanScratch` and bounded chunk reader, shared native exact reader, and image-relative reader for IAT. |
| [IAT/data.rs](IAT/data.rs) | `iat::collect_import_data`; consumes collected image metadata and returns owned import results. See the [IAT guide](IAT/README.md) for its API, fields, limits, and usage. |
| [IAT/imports_diag.rs](IAT/imports_diag.rs) | Import traversal, matching, counting, and unresolved-slot reporting. |
| [IAT/helpers.rs](IAT/helpers.rs) | Import names and IAT-slot file-offset mapping. |

## Central collection

`collect_memory_data(handle, scan_size, print_errors) -> io::Result<MemoryData>` requires `PROCESS_QUERY_INFORMATION | PROCESS_VM_READ` and successful Generic collection, including desktop enumeration. It returns owned metadata without reading all region contents or scanning signatures.

| Field | Type | Meaning |
| --- | --- | --- |
| `process` | `ProcessData` | Complete owned [Generic record](../../Generic/README.md). |
| `image` | `ProcessPeAddress` | Selected native/WoW64 PEB, main-image base, and WoW64 flag; [PE fields](../../PE/README.md#returned-records). |
| `header` | `ProcessOptionalHeader` | PE magic, declared entry RVA, image/header sizes, and section alignment. |
| `sections` | `Vec<ProcessSection>` | Declared PE section layout; separate from actual memory-map regions. |
| `regions` | `Vec<MemoryRegion>` | Filtered committed regions in ascending address order matching [config.rs](config.rs) toggles (`MEM_PRIVATE`, `MEM_MAPPED`, `MEM_IMAGE`). |
| `scan_size` | `usize` | Image-prefix bound for consumers such as IAT; does not clip the region list or region scans. |

Main-image discovery reuses Generic's native PEB address and selects the separate PEB32 for WoW64. `scan_size = None` uses `SizeOfImage`; `Some(n)` must be nonzero and no larger than the image. Setup metadata queries are independent of that prefix. Collection returns the first error without partial records.

## Region list, filtering, and classifications

`query_memory_regions(handle, print_errors) -> io::Result<Vec<MemoryRegion>>` is also exported directly by `data.rs`. Use it when only memory ranges are needed: it requires `PROCESS_QUERY_INFORMATION` and has no PE, PEB, Generic, or desktop prerequisite. It calls `VirtualQueryEx` across the address space, retains metadata rather than page contents, and stores only committed regions allowed by [config.rs](config.rs).

Always excluded from collection and reads:
- Uncommitted states: `MEM_FREE`, `MEM_RESERVE`.
- Unreadable/unsafe page protections and modifiers: `PAGE_NOACCESS`, `PAGE_GUARD`, `PAGE_NOCACHE`, `PAGE_WRITECOMBINE`.

Edit [config.rs](config.rs) and rebuild to toggle collected allocation types and executable-only filtering (`Memory/data.rs::config`):

| Constant | Default | Controls |
| --- | --- | --- |
| `SCAN_MEM_PRIVATE` | `true` | Include committed `MEM_PRIVATE` regions. |
| `SCAN_MEM_MAPPED` | `true` | Include committed `MEM_MAPPED` regions. |
| `SCAN_MEM_IMAGE` | `true` | Include committed `MEM_IMAGE` regions. |
| `MEM_PRIVATE_EXECUTABLE_ONLY` | `true` | Require executable protection for `MEM_PRIVATE` (`false` also includes readable non-executable private regions). |
| `MEM_MAPPED_EXECUTABLE_ONLY` | `true` | Require executable protection for `MEM_MAPPED` (`false` also includes readable non-executable mapped regions). |
| `MEM_IMAGE_EXECUTABLE_ONLY` | `true` | Require executable protection for `MEM_IMAGE` (`false` also includes readable non-executable image regions). |

At least one of `SCAN_MEM_PRIVATE`, `SCAN_MEM_MAPPED`, or `SCAN_MEM_IMAGE` must be enabled (verified at compile time).

| `MemoryRegion` field | Type | Meaning |
| --- | --- | --- |
| `address` | `usize` | Numeric region start. |
| `allocation_base` | `Option<usize>` | Containing allocation base when reported for committed ranges; `None` otherwise. |
| `size` | `usize` | Uniform-region byte length; remains native-width, including lengths above 4 GiB. |
| `state` | `u32` | Raw Windows region state (`MEM_COMMIT` for collected regions). |
| `protection` | `u32` | Reported protection and modifiers for committed pages; zero for uncommitted ranges. |
| `memory_type` | `u32` | Raw `MEM_IMAGE`, `MEM_MAPPED`, or `MEM_PRIVATE`; zero for uncommitted ranges. This is allocation type, not execution permission. |
| `readable` | `bool` | Committed pages without `PAGE_NOACCESS`, `PAGE_GUARD`, `PAGE_NOCACHE`, or `PAGE_WRITECOMBINE` and with a read-capable or x64 `PAGE_EXECUTE` base protection. |
| `writable` | `bool` | Committed pages without excluded modifiers that grant write/copy-on-write permission. |
| `executable` | `bool` | Committed pages without excluded modifiers whose base protection includes execution. |
| `guarded` | `bool` | Committed protection includes `PAGE_GUARD`; excluded from collection and rejected by readers. |

Read-capable base protections on x64 are `PAGE_READONLY`, `PAGE_READWRITE`, `PAGE_WRITECOPY`, `PAGE_EXECUTE`, `PAGE_EXECUTE_READ`, `PAGE_EXECUTE_READWRITE`, and `PAGE_EXECUTE_WRITECOPY`. `PAGE_EXECUTE` is treated as readable because execute access implies read access on x64 and `NtReadVirtualMemory` reads execute-only pages. Readability, writability, and executability are false for `MEM_FREE`, `MEM_RESERVE`, `PAGE_NOACCESS`, `PAGE_GUARD`, `PAGE_NOCACHE`, and `PAGE_WRITECOMBINE`. Control Flow Guard modifier bits (such as `PAGE_TARGETS_INVALID`) do not exclude otherwise valid pages.

These flags are independent classifications: a region can be readable, writable, and executable together. Executable permission identifies candidates rather than proving that a page contains instructions. JIT/stub/private unpacked allocations can qualify; encrypted or not-yet-executable code may require later recollection.

```rust
use crate::process_memory_tests::query_memory_regions;
use crate::process_signature_tests::{SignatureSet, collect_signature_data, consts::DEFAULT_SIGNATURES};
use std::os::windows::io::AsHandle;

let regions = query_memory_regions(handle.as_handle(), true)?;
let signatures = SignatureSet::new(DEFAULT_SIGNATURES, true)?;
for region in regions.iter().filter(|region| region.readable && region.executable)
{
    let result = collect_signature_data(handle.as_handle(), region, 0, &signatures, true)?;
    println!("{result:#?}");
}
```

Compile the signature list once and reuse it for each selected region. With a complete snapshot, filter `memory_data.regions` instead. Compare `allocation_base == Some(memory_data.image.image_base_address)` to focus on the main image's allocation. Retain other image/mapped/private regions for broader analysis. Discovery never changes page protections or automatically scans all regions.

## Choosing the declared entry point

`helpers::entry_point_region(image_base_address, &header, &regions, print_errors)` returns `(MemoryRegion, usize)`: the readable executable region containing `image_base + header.entry_point_rva`, plus its region-relative starting offset. It uses collected metadata without new queries or PE section names/flags.

```rust
let (region, start_offset) = crate::process_memory_tests::helpers::entry_point_region(memory_data.image.image_base_address, &memory_data.header, &memory_data.regions, true)?;
let result = collect_signature_data(handle.as_handle(), &region, start_offset, &signatures, true)?;
```

The selected read ends at that actual region's end. The declared entry RVA must be nonzero and inside the image. Missing entries return `NotFound`; absent, overlapping, unreadable, guarded, or nonexecutable mappings return `InvalidData`. Packed/modified programs may declare a loader stub; this does not recover an original entry point or follow runtime control flow.

## Shared readers

### Read configuration and lifetime

Edit [consts.rs](consts.rs) and rebuild to tune streaming reads. The constants are exported through `Memory/data.rs::consts`.

| Constant | Default | Controls |
| --- | --- | --- |
| `READ_CHUNK_SIZE` | `64 * 1024` (64 KiB) | Maximum new bytes requested in one region-read callback. |
| `MAX_READ_OVERLAP_SIZE` | `64 * 1024 - 1` (65,535 bytes) | Maximum bytes a caller may request to retain between reads for boundary comparisons. |
| `MAX_READ_BUFFER_SIZE` | `128 * 1024` (128 KiB) | Maximum requested buffer size, including new bytes and retained overlap. |

A nonempty standalone `read_region_chunks` scan allocates one `ScanScratch` buffer, reuses it across reads, and volatile-zeros it (`ptr::write_volatile` + `compiler_fence(Ordering::SeqCst)`) in `Drop` before freeing on return, including early stopping, errors, and unwinding. Callers scanning multiple regions or processes can keep one `ScanScratch` to reuse its capacity across `ScanScratch::read_region_chunks` calls, call `wipe()` to volatile-zero in place between processes without freeing, or call `release()` to volatile-zero and free the backing allocation immediately. Growing a `ScanScratch` buffer wipes and releases the previous allocation first so remote bytes never linger in a reallocated heap block, and `Debug` redacts buffer contents. It does not accumulate copies of earlier chunks. These constants bound the streaming byte buffer; compiled patterns, results, region metadata, and allocator bookkeeping are separate. The shared exact reader used by Generic/PE/IAT writes into caller-owned buffers and keeps its existing bounds.

`READ_CHUNK_SIZE` must be nonzero and fit within `MAX_READ_BUFFER_SIZE`; `MAX_READ_OVERLAP_SIZE` must be smaller than the buffer cap to leave room for new bytes. Invalid settings fail compilation. Each requested overlap must fit `MAX_READ_OVERLAP_SIZE`. Before allocating or reading, the reader checks `min(READ_CHUNK_SIZE, remaining_region_bytes) + overlap_size` for overflow and against `MAX_READ_BUFFER_SIZE`. Excessive requests return `InvalidInput` rather than shortening the scan or dropping boundary bytes.

Overlap is independent of read size, allowing a pattern to span multiple small reads. When using Signatures, allow the longest configured pattern length minus one bytes of overlap and enough total buffer space for that overlap plus a chunk. Signature pattern limits remain in `Signatures/consts.rs`.

### Streaming and exact reads

`helpers::read_region_chunks(region, start_offset, overlap_size, read_memory, visit, print_errors)` streams a selected readable suffix through a scoped `ScanScratch`. `ScanScratch::read_region_chunks(...)` provides the same streaming contract while reusing one caller-owned buffer across regions. Its exact-read callback fills each supplied buffer or fails; its visitor receives the region-relative window offset and successfully read bytes, returning false to stop.

- Read at most `READ_CHUNK_SIZE` new bytes per callback, reuse one buffer, and retain overlap locally.
- Volatile-zero buffered bytes before freeing on `Drop`, `ScanScratch::release()`, or buffer growth, and on demand via `ScanScratch::wipe()`.
- Reject null/overflowing ranges, offsets past the region, excessive overlap, and buffers above the configured cap before reading.
- Reject uncommitted (`MEM_FREE`/`MEM_RESERVE`), unreadable (`PAGE_NOACCESS`), or excluded-flag (`PAGE_GUARD`, `PAGE_NOCACHE`, `PAGE_WRITECOMBINE`) metadata with `PermissionDenied`.
- Permit offset equal to region size as an empty scan. Return actual transferred bytes.
- Never copy overlap from outside the selected range. A failed/short read returns an error without visiting partial bytes.

With the default settings, signature patterns use at most 4,095 bytes of overlap, for a buffer at most 69,631 bytes. Pattern compilation and comparisons remain in Signatures.

The crate-visible `helpers::read_process_bytes` owns the pinned native `NtReadVirtualMemory` call, checked address arithmetic, exact transfer validation, and native error preservation. PE re-exports it for existing internal callers; Generic parameters and IAT reuse this reader. `MemoryReader` retains the image-relative bounds used by IAT.

## Lifecycle and verification

The map is a non-atomic snapshot. Mappings/protections can change after discovery; reads may still fail and never convert such failures into negative signature results. The map walk checks forward progress and reports changed ranges as `Interrupted`; `ERROR_INVALID_PARAMETER` after traversal marks the documented address-space end. Allocation failures return `OutOfMemory`; Win32/NTSTATUS errors use `ErrorHandle`. Returned records own their metadata and do not keep handles or pages alive.

The full collector retains Generic/PE failure requirements. Use standalone `query_memory_regions` for targets whose PE headers cannot be parsed. Components are currently compiled in test builds; ETW does not invoke them.

`cargo check --offline --tests` compiles Memory and IAT through the current test-only module declarations. The current Memory sources contain no automated tests; compilation does not verify live map collection, filtering, streaming, or import traversal. Live full collection requires desktop enumeration, and WoW64 needs separate verification. See [IAT usage and verification](IAT/README.md#usage-and-verification) for an import-scan example and its coverage limits.

References: [VirtualQueryEx](https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-virtualqueryex), [memory-region fields](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-memory_basic_information), [page protections](https://learn.microsoft.com/en-us/windows/win32/memory/memory-protection-constants), [PE format](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format).
