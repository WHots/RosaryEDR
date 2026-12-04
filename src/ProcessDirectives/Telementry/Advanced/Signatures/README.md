# Memory-region signatures

Signatures compares a generic list of byte arrays against local buffers or bytes streamed from a caller-selected memory region. The bytes can represent code, text, file markers, or any other binary data. Memory owns discovery, classification, entry-point selection, and native/chunk reads; Signatures owns pattern compilation, comparison, and owned scan outcomes.

## Files

| File | Role |
| --- | --- |
| [data.rs](data.rs) | Caller-selected region collector, public `SignatureSet` export, and owned `SignatureData`/`SignatureResult` records. |
| [consts.rs](consts.rs) | `SignaturePattern`, labeled `ByteSignature` entries, `DEFAULT_SIGNATURES`, and scan limits. Add catalog entries here. |
| [helpers.rs](helpers.rs) | Reusable `SignatureSet` and `CompiledSignature`, optional text parsing, compact anchor skip tables, and comparison of local or Memory-provided bytes. |

## Generic byte lists

Put arbitrary byte arrays into a labeled list and build a `SignatureSet` once. Arrays, slices, vectors, and string byte slices all supply `&[u8]`. Convert numbers with explicit byte ordering such as `to_le_bytes()` before adding them.

```rust
use crate::process_signature_tests::{SignatureSet, consts::{ByteSignature, SignaturePattern}};

let binary = vec![0, 0xFF, 0x80];
let patterns = [
    ByteSignature { name: "binary_marker", pattern: SignaturePattern::Bytes(&binary) },
    ByteSignature { name: "text_marker", pattern: SignaturePattern::Bytes(b"example") },
    ByteSignature { name: "masked_marker", pattern: SignaturePattern::Masked { bytes: &[0x48, 0, 0xC3], masks: &[0xFF, 0, 0xFF] } },
];
let signatures = SignatureSet::new(&patterns, true)?;

let read_bytes = [0x90, 0, 0xFF, 0x80, 0x48, 0x17, 0xC3];
for (name, offset) in signatures.find_matches(&read_bytes)
{
    println!("{name} found at buffer offset {offset}");
}
```

The set owns normalized patterns and labels, so input lists and arrays can be dropped after construction. Reuse the same set across buffers, regions, and processes. `find_matches` is a lazy, allocation-free iterator returning each matching label and its first buffer-relative offset in catalog order. It searches only the supplied slice and keeps no match state between calls. Supply only successfully read bytes; independent local calls do not preserve boundary overlap.

Debugger text is an optional input format. It is parsed once when building the set; the matching path uses normalized bytes and masks for every input format. The default catalog in `consts.rs` uses exact and masked arrays.

## Pattern inputs

`ByteSignature { name, pattern }` accepts four explicit formats:

| `SignaturePattern` | Example | Meaning |
| --- | --- | --- |
| `Bytes(&[u8])` | `Bytes(&[0x48, 0x8B, 0, 0xC3])` | Every byte, including zero, is literal. |
| `Masked { bytes, masks }` | `bytes: &[0x48, 0x8B, 0, 0xA0, 0x0F]`, `masks: &[0xFF, 0xFF, 0, 0xF0, 0x0F]` | Match `(actual & mask) == (expected & mask)` at each position. `00` ignores a byte; `F0`/`0F` constrain one nibble. Masks are bit masks rather than boolean values. |
| `Ida(&str)` | `Ida("48 8B ? A? ?F C3")` | Spaced byte tokens; `?` or `??` consumes one wildcard byte. Case-insensitive hex and nibble masks are accepted. |
| `X64Dbg(&str)` | `X64Dbg("#488B??A??FC3#")` | Compact or spaced nibble patterns, with optional paired `#` delimiters. `A?` constrains the high nibble; `?F` constrains the low nibble. |

IDA mode implements byte-signature tokens, with nibble wildcards as an extension. Single hex digits are byte values (`A` means `0A`); multi-byte numeric tokens, quoted strings, encoding options, and expressions from IDA's broader search language are rejected. This keeps `Ida("21CD")` from silently taking on different byte ordering.

x64dbg mode joins hex/wildcard nibbles across whitespace; an odd trailing nibble gets a wildcard low nibble (`A` means `A?`). Wildcard-only x64dbg patterns are rejected. IDA and masked-array wildcard-only patterns match the first range long enough to contain them. Unsupported characters are errors; they are never silently discarded.

Syntax follows the common byte-pattern subset described by [IDA's binary-pattern API](https://python.docs.hex-rays.com/ida_bytes/index.html), [x64dbg's find command](https://help.x64dbg.com/en/latest/commands/searching/find.html), and its [pattern parser](https://github.com/x64dbg/x64dbg/blob/development/src/dbg/patternfind.cpp). It does not execute debugger commands or formatting expressions.

## Local byte arrays

`CompiledSignature::from_pattern(pattern, print_errors) -> io::Result<CompiledSignature>` parses and normalizes a pattern once, builds its skip table, and owns its bytes/masks. Reuse it for repeated searches:

```rust
use crate::process_signature_tests::consts::SignaturePattern;
use crate::process_signature_tests::helpers::CompiledSignature;

let signature = CompiledSignature::from_pattern(SignaturePattern::Ida("48 8B ? A? ?F C3"), false)?;
let bytes = [0x90, 0x48, 0x8B, 0x00, 0xA2, 0x3F, 0xC3];
assert_eq!(signature.find(&bytes), Some(1));
let found = signature.find(&bytes).is_some();
```

`find` returns the first byte offset or `None`, performs no allocations or memory API calls, and requires no process handle. It searches only the supplied bytes. For a partially filled buffer, supply only its successfully transferred prefix.

## Scanning a selected memory region

`collect_signature_data(handle: BorrowedHandle<'_>, region: &MemoryRegion, start_offset: usize, signatures: &SignatureSet, print_errors: bool) -> io::Result<SignatureData>`

Pass a region discovered by [Memory/data.rs](../Memory/data.rs), a region-relative starting offset, and a handle with `PROCESS_VM_READ` to the same process. Signatures does not query the PEB, parse image headers, enumerate regions, or choose sections. Memory supplies those decisions and owns the native/chunk readers.

```rust
use crate::process_signature_tests::{SignatureSet, collect_signature_data, consts::DEFAULT_SIGNATURES};
use std::os::windows::io::AsHandle;

let signatures = SignatureSet::new(DEFAULT_SIGNATURES, true)?;
for region in memory_data.regions.iter().filter(|region| region.readable && region.executable)
{
    let result = collect_signature_data(handle.as_handle(), region, 0, &signatures, true)?;
    println!("{result:#?}");
}
```

Use `Memory/data.rs::query_memory_regions` when only the region list is needed, without full Generic/PE collection. Choose `readable` ranges for general byte/string signatures, or `readable && executable` for code candidates. Allocation type (`MEM_IMAGE`, `MEM_MAPPED`, `MEM_PRIVATE`) is independent of access permission. No region is automatically selected or scanned.

To preserve an entry-point-focused start, let Memory select the actual containing region:

```rust
let (region, start_offset) = crate::process_memory_tests::helpers::entry_point_region(memory_data.image.image_base_address, &memory_data.header, &memory_data.regions, true)?;
let result = collect_signature_data(handle.as_handle(), &region, start_offset, &signatures, true)?;
```

The range is exactly `[region.address + start_offset, region.address + region.size)`. Offset zero scans the full region; an offset equal to its length is empty. The list and these bounds are independent of `MemoryData.scan_size`, which limits image-relative consumers such as IAT. Matches never cross a selected region boundary.

Memory rejects null/overflowing bounds, starts past the region, uncommitted/unreadable (`MEM_FREE`, `MEM_RESERVE`, `PAGE_NOACCESS`) ranges, and excluded page flags (`PAGE_GUARD`, `PAGE_NOCACHE`, `PAGE_WRITECOMBINE`) before reading. On x64, `PAGE_EXECUTE` is treated as read-capable so execute-only payloads can be scanned. Memory's permission snapshot can become stale; native read failures remain errors rather than successful negative scans.

## Matching and read behavior

`helpers::scan_region_signatures(region, start_offset, &signatures, read_memory, print_errors)` borrows an already compiled `SignatureSet` and delegates reading to `Memory/helpers.rs::read_region_chunks`. Its read callback must fill each supplied buffer or fail. Every completed read is compared immediately against the pending patterns.

- Compile each list once, outside the region loop. Region scans allocate owned results and Memory's bounded buffer; they do not rebuild patterns or skip tables. No allocations occur in the per-chunk matching loop.
- Share each read across all pending patterns. Memory's configurable `READ_CHUNK_SIZE` defaults to 64 KiB of new data per call; the reader retains up to the longest pattern length minus one bytes locally.
- Preserve cross-chunk matches using at most 4,095 bytes of overlap, giving a scan buffer no larger than 69,631 bytes with default read settings. [Memory/consts.rs](../Memory/consts.rs) controls chunk size, overlap allowance, and total buffer capacity; requests exceeding those limits return errors. The buffer is reused and freed when the scan returns. There is no whole-region allocation or per-pattern remote reread.
- Use the longest contiguous exact-byte run as an anchor when available, preventing surrounding wildcards from shortening that run's skip distances. Patterns without exact bytes use mask-aware fallback tables. Exact patterns use whole-slice comparison and retain no mask allocation; one-byte exact anchors use direct byte search.
- Store each 256-entry skip table as `u16` values: 512 bytes per pattern. Tables plus owned patterns, labels, results, and region metadata are additional to the read buffer.
- Retain the first occurrence of each pattern, in input order; repeated catalog entries produce separate outcomes.
- Stop when all possible patterns are found or the selected suffix ends. Patterns longer than the suffix are immediately false; an empty range reads nothing.
- Return the first failure without partial results. Native exact-transfer checks and error preservation live in Memory; failed or partially transferred bytes never reach the matcher.

All returned metadata/strings are owned and may outlive the process handle and input pattern arrays. Target bytes and mappings can change between reads; results are not atomic snapshots or proof of instruction boundaries/malicious behavior. Success does not print data automatically.

Each pending pattern still searches the local buffer separately. Repetitive or wildcard-heavy inputs can require checking every candidate; one absent pattern can require reading the entire selected suffix. There is no scan time budget or cancellation API, and throughput has not been benchmarked. Select relevant ranges and measure release builds before scheduling frequent large-process scans.

## Returned records and limits

Both records implement `Debug, Clone, PartialEq, Eq`.

| Field | Type | Meaning |
| --- | --- | --- |
| `SignatureData.region` | `MemoryRegion` | Copy of the caller-selected [memory-region metadata](../Memory/README.md#region-list-and-classifications). |
| `SignatureData.scan_start_offset` | `usize` | Scan start relative to the original region; retains native width. |
| `SignatureData.bytes_read` | `usize` | Actual transferred scan bytes; may be smaller than the suffix after early stopping. |
| `SignatureData.signatures` | `Vec<SignatureResult>` | Outcomes in input order. |
| `SignatureResult.name` | `String` | Owned catalog label. |
| `SignatureResult.found` | `bool` | Whether the pattern matched in the selected suffix. |
| `SignatureResult.region_offset` | `Option<usize>` | First match relative to the original region, including any starting offset; absent for no match. |
| `SignatureResult.address` | `Option<usize>` | Numeric remote address of the first match; absent for no match. |

Generic memory ranges do not imply PE RVAs or section offsets. Compute a module-relative address only when the caller has independently established the containing module.

Limits are 1-256 signatures, 1-128 bytes per nonempty label without NULs, 1-4096 decoded bytes per pattern, and 16,386 ASCII bytes per textual pattern. Byte/mask arrays must have equal lengths. Bad patterns/catalogs/bounds return `InvalidInput`; unscannable region metadata returns `PermissionDenied`; allocations return `OutOfMemory`. Native/Win32 errors preserve their codes through `ErrorHandle`, and successful short reads return `UnexpectedEof`. `print_errors` controls diagnostics rather than results.

The starter catalog contains NOP/INT3 padding, RET, and a masked relative-call/RET sequence. These are example byte patterns. Add an exact/masked array to `DEFAULT_SIGNATURES` or supply your own list; pattern contents have no effect on region selection or classification.

## Verification

Compiled in test builds as `process_signature_tests`; ETW does not invoke this component.

```powershell
cargo test --offline process_signature_tests
cargo test --offline process_memory_tests
cargo clippy --offline --all-targets -- -D warnings
```

Tests cover owned generic byte lists, reuse across independent regions, fixed-byte anchors against a reference matcher, pattern syntax, malformed input, literal zeros, bit/nibble masks, randomized reference comparisons, first matches, maximum cross-chunk overlap, shared reads, early stopping, failed transfers, native-width ranges above 4 GiB, unreadable/guarded input, native access errors, and the live Memory-discovery-to-Signatures handoff.
