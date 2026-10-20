# Memory IAT scanner

Scans a process's main executable image for selected Windows API imports. It matches exact API names, groups hits by DLL/API, and returns each group's count and IAT-slot VA, RVA, optional file offset, and sampled function pointer. Counts represent import slots, not executed calls.

## Files

| File | Role |
| --- | --- |
| [imports_diag.rs](imports_diag.rs) | Core import-table traversal, matching, counting, and unresolved import reporting. |
| [helpers.rs](helpers.rs) | Bounded memory reads, import-name reading, and address/file-offset mapping. |
| [data.rs](data.rs) | `collect_memory_data`; retains Generic/PE metadata during scanning and returns owned results. |

## Compatibility

- **Collector:** Windows 10+ x64 project target (`x86_64-pc-windows-msvc`), stable Rust, and `windows-sys` 0.61.2.
- **Target images:** native x64 PE32+ and x86 PE32 processes running under WoW64. ARM/ARM64 images are unsupported.
- **Import tables:** ordinary imports and RVA-based delay-load imports. Legacy VA-based delay descriptors return `Unsupported`.
- **Unresolved names:** ordinal-only imports and missing lookup tables are returned in `unresolved`; `name_coverage_complete` becomes false.
- **Access:** requires `PROCESS_QUERY_INFORMATION | PROCESS_VM_READ` and successful Generic collection. Its window enumeration requires an accessible desktop; an `EnumWindows` failure stops collection before scanning.

## Usage and scope

Call `collect_memory_data(handle, api_names, scan_size, print_errors)`. Use `None` for the main image's full declared size, or `Some(byte_count)` for a prefix beginning at its base. Required import metadata must fit that prefix; truncated or unreadable data returns an error.

Coverage is the main executable's declared import slots. Other modules' imports and APIs resolved dynamically outside these tables are outside the scan. Results are mutable-memory snapshots; a match does not verify its pointer target. File offsets are optional because some memory locations have no file backing.

Currently compiled in test builds as `process_memory_tests`; ETW callbacks do not invoke it. PE32/PE32+ parser fixtures are covered by tests; live WoW64 and delay-load targets still require manual verification.

See the [full API, result fields, examples, and tests](../../README.md#advanced-memory-iat-scanner).
