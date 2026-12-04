# PE process telemetry

Windows x64 reader for native x64/WoW64 mapped PE images. Queries borrow process handles, return owned metadata, and reuse the shared exact native reader in [Memory/helpers.rs](../Advanced/Memory/helpers.rs), backed by cached typed `NtReadVirtualMemory` from [imports.rs](../../imports.rs).

| File | Responsibility |
| --- | --- |
| [data.rs](data.rs) | PE module entry point, image-address and optional-header records, and query re-exports. |
| [consts.rs](consts.rs) | PEB image-base offsets, section-count limit, PE markers, and basic x64 opcode bytes. |
| [helpers.rs](helpers.rs) | PEB/image discovery and shared marker/COFF/optional-header validation. |
| [sections.rs](sections.rs) | Bounded section-table read and owned remote section metadata. |
| [signatures.rs](signatures.rs) | Exact local-slice matching and re-exports of the signature byte arrays. |

The module compiles in test builds as `crate::process_pe_tests` and exposes `consts`, `helpers`, `sections`, and `signatures`. [Telemetry integration](../README.md#current-integration).

## API and access

Process queries take `handle: BorrowedHandle<'_>` and `print_errors: bool`. Header/section queries additionally take `image_base_address: usize` between those arguments. The base is a remote mapped-image address, not a local pointer or file offset.

| Function | Return |
| --- | --- |
| `query_process_pe_address(handle, print_errors)` | `io::Result<ProcessPeAddress>` |
| `query_process_pe_address_from_peb(handle, native_peb_base_address, print_errors)` | `io::Result<ProcessPeAddress>`; reuses Generic's native PEB address for the same process. |
| `validate_process_pe_image(handle, image_base_address, print_errors)` | `io::Result<usize>`; remote NT signature address. |
| `query_process_image_file_header(handle, image_base_address, print_errors)` | `io::Result<IMAGE_FILE_HEADER>` |
| `query_process_image_optional_header(handle, image_base_address, print_errors)` | `io::Result<ProcessOptionalHeader>` |
| `sections::query_process_sections(handle, image_base_address, print_errors)` | `io::Result<Vec<ProcessSection>>` |
| `signatures::contains_signature(read_bytes: &[u8], signature: &[u8])` | `bool`; no process handle/reporting flag. |

- Discovery: `PROCESS_QUERY_INFORMATION` or `PROCESS_QUERY_LIMITED_INFORMATION`, plus `PROCESS_VM_READ`.
- Headers/sections at an independently known base: `PROCESS_VM_READ` only.
- Local signature matching: no process access.
- Use [open_process](../../handle.rs), import `AsHandle`, and borrow with `handle.as_handle()`. Helpers never close the caller's handle.

`data.rs` re-exports Memory's `read_process_bytes` for the IAT scanner. The reader checks address arithmetic, reads into the supplied initialized slice with cached `NtReadVirtualMemory`, and requires the exact requested transfer count. Callers apply their own image and scan bounds. [Memory IAT scanner](../README.md#advanced-memory-iat-scanner).

## Returned records

`ProcessPeAddress`, `ProcessOptionalHeader`, and `ProcessSection` support `Debug, Clone, Copy, PartialEq, Eq`. Numeric metadata can outlive the handle; it retains no remote memory.

| Record.field | Type | Meaning |
| --- | --- | --- |
| `ProcessPeAddress.peb_base_address` | `usize` | Selected native PEB64 or WoW64 PEB32. |
| `ProcessPeAddress.image_base_address` | `usize` | Main executable base reported by that PEB, after marker validation. |
| `ProcessPeAddress.is_wow64` | `bool` | Whether discovery selected PEB32. |
| `ProcessOptionalHeader.magic` | `u16` | PE32 `0x10B` or PE32+ `0x20B`, matching the machine. |
| `ProcessOptionalHeader.entry_point_rva` | `u32` | Declared `AddressOfEntryPoint` relative to the loaded image base; zero means absent, and nonzero values must fit `SizeOfImage`. This is not a remote pointer or recovered runtime entry point. |
| `ProcessOptionalHeader.size_of_image` | `u32` | Declared in-memory image size. |
| `ProcessOptionalHeader.size_of_headers` | `u32` | Declared combined header size. |
| `ProcessOptionalHeader.section_alignment` | `u32` | Declared in-memory section alignment. |
| `ProcessSection.name` | `[u8; 8]` | Raw name; may fill all bytes or contain non-UTF-8 data. |
| `ProcessSection.address` | `usize` | Remote image base + section RVA. |
| `ProcessSection.size` | `u32` | Declared span: `max(virtual_size, raw_data_size)`. |
| `ProcessSection.virtual_address` | `u32` | Original section RVA. |
| `ProcessSection.virtual_size` | `u32` | Original virtual size. |
| `ProcessSection.raw_data_size` | `u32` | Original file-backed size. |
| `ProcessSection.raw_data_offset` | `u32` | Original file offset; not a remote address. |
| `ProcessSection.characteristics` | `u32` | Declared section flags, not current page protections. |

`IMAGE_FILE_HEADER` is the existing `windows-sys::Win32::System::Diagnostics::Debug` record:

| Field | Type | Meaning |
| --- | --- | --- |
| `Machine` | `u16` | x86 `0x014C` or x64 `0x8664`. |
| `NumberOfSections` | `u16` | Declared section count. |
| `TimeDateStamp` | `u32` | Original timestamp. |
| `PointerToSymbolTable` | `u32` | Symbol-table file offset. |
| `NumberOfSymbols` | `u32` | Original symbol count. |
| `SizeOfOptionalHeader` | `u16` | Declared optional-header bytes. |
| `Characteristics` | `u16` | Original image flags. |

## Discovery and validation boundaries

Each query validates only the stages needed for its result; COFF queries do not validate optional headers/sections.

1. **Discovery:** `query_process_pe_address` obtains the native PEB through Generic's `query_process_basic_information`; `query_process_pe_address_from_peb` reuses an already collected native PEB address from the same process. `NtQueryInformationProcess(ProcessWow64Information)` selects the separate PEB32 when nonzero, otherwise use that native PEB64 address. Read `ImageBaseAddress` at x64 offset `0x10` (8 bytes) or WoW64 offset `0x08` (4 bytes, zero-extended). Validate query lengths, PEB32 range, nonzero addresses, arithmetic, and exact transfers; validate image markers before returning.
2. **Markers:** Read the 64-byte DOS header; require `MZ` at base. Signed `e_lfanew` at `0x3C` must be at least 64. Check arithmetic and read exactly 4 bytes at `base + e_lfanew` for `PE\0\0`. Return that NT signature address. No allocation depends on `e_lfanew`; matches elsewhere do not qualify.
3. **COFF:** Read all 20 bytes after the NT signature. Require supported machine, 1-96 sections, `IMAGE_FILE_EXECUTABLE_IMAGE`, and optional-header size at least 96 bytes (x86) or 112 (x64). DLLs with the flag are accepted; sizes need not equal 224/240. Timestamp/symbol fields are uninterpreted.
4. **Optional header:** Read the first 64 bytes. Require machine/magic agreement; nonzero image/header sizes and alignment; headers within image; `SizeOfImage` divisible by `SectionAlignment`; entire declared optional header within `SizeOfHeaders`; nonoverflowing addresses. Read `AddressOfEntryPoint` at common PE32/PE32+ offset `0x10`; allow zero for an absent entry point, otherwise require the RVA below `SizeOfImage`. This is not a full optional-header/data-directory parser and does not establish whether the entry point belongs to an executable section.
5. **Sections:** Reuse validated headers via private `ValidatedImage`. Locate the table using declared `SizeOfOptionalHeader`; require the complete table within `SizeOfHeaders`. Read once into a stack buffer bounded to `96 * 40 = 3840` bytes. Each RVA must align to `SectionAlignment`; checked RVA + span must fit `SizeOfImage`; remote address must not overflow. Zero spans remain zero.

Section records preserve table order. Allocation depends on section count, not content sizes; failures return no partial list. Contents, overlap, ordering, and actual memory-map extents are not validated. Declared section spans need not be wholly readable.

The main executable's declared entry VA is `image.image_base_address + optional.entry_point_rva` when the RVA is nonzero. [Memory's entry-point selector](../Advanced/Memory/README.md#choosing-the-declared-entry-point) finds its containing readable executable memory region in the collected map; callers may then pass that region and offset to Signatures. Section names/flags are not needed for that choice. Packed or modified images may declare a loader stub; this is not original-entry-point recovery or the current thread instruction pointer.

PEB/headers are target-controlled and reads are non-atomic. Memory can change, unmap, or lose access after validation. These checks establish neither full PE validity, image authenticity, nor a file-signature verification. Never dereference remote addresses locally.

## Exact byte signatures

The arrays are defined in `consts` and also available through `signatures`.

| Constant | Bytes |
| --- | --- |
| `MZ_SIGNATURE` | `4D 5A` |
| `PE_SIGNATURE` | `50 45 00 00` |
| `X64_NOP` | `90` |
| `X64_RET` | `C3` |
| `X64_INT3` | `CC` |

`contains_signature` searches an exact contiguous pattern, including overlapping candidates. Empty patterns, short data, or absent matches return `false`. Zeros are literal; no wildcards, allocations, or memory reads. Separate calls do not match across read boundaries.

After checking native status and `bytes_read <= buffer.len()`, pass only `&buffer[..bytes_read]`. For example: `contains_signature(&buffer[..bytes_read], &X64_RET)`. Untransferred buffer space can contain stale/padding bytes. Bound any caller-owned section-read buffers rather than allocating directly from untrusted declared spans.

Opcode matches establish neither instruction boundaries, executable code, nor malicious behavior; this is not a disassembler.

## Errors

`print_errors = true` enables [ErrorHandle](../../../ErrorHandle/README.md) diagnostics; `false` preserves returned errors silently. Successful queries do not print. The matcher returns only a boolean.

| Failure | Result |
| --- | --- |
| Native process query/read | Typed `NtStatusError` with original status/mapped Win32 code. |
| Export resolution | Win32-backed loader error. |
| Invalid marker/header/size/address/range | `InvalidData` |
| Successful short remote read | `UnexpectedEof` |
| Section-vector reservation | `OutOfMemory` |

All remote memory reads use the pinned typed API pointer.

## Example and verification

Optional test for [src/main.rs](../../../main.rs), using existing test-only declarations:

```rust
#[test]
fn inspect_process_pe() -> std::io::Result<()>
{
    use crate::process_handle_tests::open_process;
    use crate::process_pe_tests::{query_process_pe_address, query_process_image_file_header, query_process_image_optional_header, sections::query_process_sections};
    use std::os::windows::io::AsHandle;
    use windows_sys::Win32::System::Threading::{PROCESS_QUERY_INFORMATION, PROCESS_VM_READ};

    let handle = open_process(std::process::id(), PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, false)?;
    let image = query_process_pe_address(handle.as_handle(), false)?;
    let file = query_process_image_file_header(handle.as_handle(), image.image_base_address, false)?;
    let optional = query_process_image_optional_header(handle.as_handle(), image.image_base_address, false)?;
    let sections = query_process_sections(handle.as_handle(), image.image_base_address, false)?;
    drop(handle);

    println!("{image:#?}\n{optional:#?}\n{sections:#?}");
    println!("Machine=0x{:04X}, sections={}", file.Machine, file.NumberOfSections);
    Ok(())
}
```

`cargo test --offline pe_optional_headers` checks entry RVAs in PE32/PE32+ header fixtures. Memory's integration test verifies live main-image entry-point discovery, region selection, and the handoff into Signatures. After adding the example, `cargo test inspect_process_pe -- --nocapture` exercises current-process discovery/headers/sections without administrator permissions. Keep the process handle open when reading section contents. Live WoW64 targets require separate manual verification.

## References

[PE format](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format), [Microsoft PEB](https://learn.microsoft.com/en-us/windows/win32/api/winternl/ns-winternl-peb), [Geoff Chappell PEB](https://www.geoffchappell.com/studies/windows/km/ntoskrnl/inc/api/pebteb/peb/index.htm), [Vergilius x64 PEB](https://www.vergiliusproject.com/kernels/x64/windows-11/24h2/_PEB). PEB layouts are internal and can change.
