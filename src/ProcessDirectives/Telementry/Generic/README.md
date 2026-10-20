# Generic process telemetry

[data.rs](data.rs) centralizes nine queries into owned `ProcessData`. Query individual helpers when only part of the metadata is needed. Windows x64; current integration is [test-only](../README.md#current-integration).

| File | Responsibility |
| --- | --- |
| [data.rs](data.rs) | Collector, `ObjectData`, `ProcessBasicData`, `ProcessData`; re-exports `ProcessProtection`, `ProcessAccount`, `ProcessWindowData`. |
| [helpers.rs](helpers.rs) | Object/process metadata, protection, elevation, privileges, account, parameters. |
| [handle_objects.rs](handle_objects.rs) | Handle snapshots and per-type counts. |
| [window_objects.rs](window_objects.rs) | Desktop window enumeration and visibility. |

## API and access

All functions take `handle: BorrowedHandle<'_>, print_errors: bool` and return `io::Result<T>`, except `is_process_elevated`, which returns a plain `bool`. Borrow with `handle.as_handle()`; the caller owns/closes the process handle. `print_errors` enables stderr diagnostics, not automatic data printing.

Access shorthand: query = `PROCESS_QUERY_INFORMATION`; limited = `PROCESS_QUERY_LIMITED_INFORMATION`; read = `PROCESS_VM_READ`. Token queries separately open an owned token with `TOKEN_QUERY`.

| Function | T | Access | Native operation |
| --- | --- | --- | --- |
| `collect_process_data` | `ProcessData` | query + read | Runs the nine helpers below in table order. |
| `helpers::query_object_basic_information` | `PUBLIC_OBJECT_BASIC_INFORMATION` | Valid object handle | `NtQueryObject(ObjectBasicInformation)` |
| `helpers::query_process_basic_information` | `PROCESS_BASIC_INFORMATION` | query or limited | `NtQueryInformationProcess(ProcessBasicInformation)` |
| `helpers::query_process_protection` | `ProcessProtection` | query or limited | `NtQueryInformationProcess(ProcessProtectionInformation)` |
| `helpers::is_process_elevated` | `bool` directly | query | `NtOpenProcessToken`, `NtQueryInformationToken(TokenElevation)` |
| `helpers::query_enabled_process_privileges` | `Vec<String>` | query | `NtOpenProcessToken`, `NtQueryInformationToken(TokenPrivileges)` |
| `helpers::query_process_account` | `ProcessAccount` | query | `TokenUser`, SID conversion, account lookup |
| `handle_objects::query_process_handle_type_counts` | `BTreeMap<String, usize>` | query | `ProcessHandleInformation`, `NtQueryObject(ObjectTypesInformation)` |
| `helpers::query_process_parameters` | `ProcessParameters` | query or limited, plus read | Native/WoW64 PEB selection, `NtReadVirtualMemory` |
| `window_objects::query_process_windows` | `ProcessWindowData` | query or limited | PID-filtered top-level/child/message-only enumeration |

The collector returns the first error unchanged, with no partial record, except that elevation-query failures produce `false`. Account-name lookup is optional: SID plus empty names is successful. Basic native object/process structures are copied into the corresponding owned snake_case fields; fixed-size queries validate returned lengths.

## Returned records

Records own their data and contain no owned handles or borrowed remote pointers. `ProcessData` supports `Debug, Clone, PartialEq, Eq` and can outlive its source handle. Keep this complete field inventory synchronized whenever Generic results change; add new complete-collection results in `data.rs`.

### ProcessData

| Field | Type | Meaning |
| --- | --- | --- |
| `object` | `ObjectData` | Queried object/handle metadata. |
| `process` | `ProcessBasicData` | Native process metadata. |
| `protection` | `ProcessProtection` | Raw/decoded process protection. |
| `is_elevated` | `bool` | True when the primary token is elevated; false when unelevated or the elevation query fails. |
| `enabled_privileges` | `Vec<String>` | Enabled primary-token privilege names. |
| `process_account` | `ProcessAccount` | Primary-token SID and resolved name strings. |
| `handle_type_counts` | `BTreeMap<String, usize>` | Owned-handle counts by native type name, sorted by name. |
| `current_directory` | `PathBuf` | Current directory from process parameters. |
| `command_line` | `OsString` | Full stored command line, including quoting/arguments. |
| `window_objects` | `ProcessWindowData` | Process-owned windows on the collector's current desktop. |

Nine queries fill ten fields: the parameter query supplies both path and command line.

### Process elevation

`helpers::is_process_elevated(handle: BorrowedHandle<'_>, print_errors: bool) -> bool` reads the primary token's `TOKEN_ELEVATION.TokenIsElevated` through native token APIs. Nonzero returns `true`; zero returns `false`. A process launched unelevated by an Administrators-group member returns `false`.

The helper requests `TOKEN_QUERY`, uses a fixed-size aligned stack buffer, validates the returned length, and automatically closes its owned token. No process-memory read is required. It checks the primary token rather than thread impersonation or account group membership.

Native query failures, missing successful token handles, and malformed lengths return `false`; `print_errors` controls diagnostics through `ErrorHandle`. Consequently, `false` can also mean the elevation state could not be read. This fallback also applies to `ProcessData.is_elevated`.

### ObjectData

| Field | Type | Meaning |
| --- | --- | --- |
| `attributes` | `u32` | Native queried-handle attributes. |
| `granted_access` | `PROCESS_ACCESS_RIGHTS` | Access actually granted to this handle. |
| `handle_count` | `u32` | Open handles referencing this object across the system. |
| `pointer_count` | `u32` | Kernel references to this object. |
| `reserved` | `[u32; 10]` | Uninterpreted native reserved values. |

These are object reference counts, separate from handles owned by the target process. The standalone object query also accepts non-process objects.

### ProcessBasicData

| Field | Type | Meaning |
| --- | --- | --- |
| `exit_status` | `NTSTATUS` | Native exit status. |
| `peb_base_address` | `usize` | Remote native PEB address; does not select/read WoW64 PEB32. |
| `affinity_mask` | `usize` | Native affinity mask. |
| `base_priority` | `i32` | Native base priority. |
| `process_id` | `usize` | Queried PID. |
| `parent_process_id` | `usize` | Reported parent PID. |

Identifiers/addresses retain native width. Never dereference remote addresses locally.

### ProcessProtection

Defined in `helpers.rs`; re-exported by `data.rs`.

| Field | Type | Meaning |
| --- | --- | --- |
| `level` | `u8` | Original protection byte. |
| `protection_type` | `u8` | `level & 0x07`; 0 none, 1 protected-light, 2 protected. |
| `audit` | `bool` | `level & 0x08 != 0`. |
| `signer` | `u8` | `level >> 4`: 0 none, 1 Authenticode, 2 CodeGen, 3 Antimalware, 4 Lsa, 5 Windows, 6 WinTcb, 7 WinSystem, 8 App. |

Unknown categories are preserved. Protection metadata does not verify executable signatures.

### ProcessAccount

Defined in `helpers.rs`; re-exported by `data.rs`.

| Field | Type | Meaning |
| --- | --- | --- |
| `sid` | `String` | Primary-token user SID, e.g. `S-1-5-18`. |
| `account_name` | `String` | Resolved account name; `""` when lookup fails. |
| `domain` | `String` | Resolved domain/computer name; `""` on lookup failure or a successful empty domain. |

Compare directly: `data.process_account.account_name == "willi"`.

- Identifies the running account via `TokenUser`, not `TokenOwner` or a thread impersonation token. Original requesting/creator identity requires creation-time telemetry such as Security Event 4688.
- Uses a pointer-aligned stack buffer sized for `TOKEN_USER + SECURITY_MAX_SID_SIZE`; validates returned length, SID pointer/alignment, and complete SID span.
- `ConvertSidToStringSidW` output is copied and released with `LocalFree`.
- `LookupAccountSidW` uses sizing/data calls with bounded name buffers. Either lookup failing preserves SID and leaves both names empty; optional reporting follows `print_errors`. Lookup can contact domain controllers; no cache is retained.
- Names convert from UTF-16 to UTF-8 `String`. Invalid UTF-16 returns `InvalidData` without replacement characters. Token, conversion, malformed-data, and fallible-allocation failures remain errors.
- The helper closes its separate token on every owned return path; no process-memory read is needed.

### ProcessParameters

`helpers::ProcessParameters` owns `current_directory: PathBuf` and `command_line: OsString`, moved into `ProcessData`. Both preserve Windows UTF-16, including unpaired surrogates.

The helper selects native PEB64 or WoW64 PEB32 and reads the process-parameters pointer, bounded prefix, and strings:

| Target | PEB ProcessParameters offset | Prefix bytes | CurrentDirectory descriptor | CommandLine descriptor |
| --- | --- | --- | --- | --- |
| x64 | `0x20` | 128 | `0x38` | `0x70` |
| WoW64 x86 | `0x10` | 72 | `0x24` | `0x40` |

Checks cover normalized pointers, declared block sizes, even UTF-16 lengths, length/capacity consistency, alignment, checked address arithmetic, and exact transfers. Native 16-bit string lengths bound allocations; empty strings stay empty.

Process-parameter snapshots retain Generic's native/WoW64 pointer and string bounds, while the shared native read implementation lives in [Memory/helpers.rs](../Advanced/Memory/helpers.rs). It preserves exact-transfer checks and original native errors.

These are mutable stored values observed at collection time. The current directory can change; the command line can be modified and does not prove original startup arguments.

### ProcessWindowData and WindowData

`ProcessWindowData` is defined in `window_objects.rs` and re-exported by `data.rs`.

| Record.field | Type | Meaning |
| --- | --- | --- |
| `ProcessWindowData.handle_count` | `usize` | Unique HWND count; equals `windows.len()`. |
| `ProcessWindowData.invisible_count` | `usize` | Entries whose `is_visible` is false. |
| `ProcessWindowData.windows` | `Vec<WindowData>` | Owned entries sorted by numeric handle and deduplicated. |
| `WindowData.handle` | `usize` | Opaque numeric HWND snapshot. |
| `WindowData.thread_id` | `u32` | Creating thread ID. |
| `WindowData.is_visible` | `bool` | Result of `IsWindowVisible` when sampled. |

- Enumerates top-level windows, all descendants, then message-only windows/descendants. PID filtering includes target children beneath another process's parent; destroyed windows without queryable owners are skipped.
- Scope is the collector thread's current desktop/window station/session. Empty success returns zero counts/empty vector; it does not establish absence on other desktops.
- Invisible means `IsWindowVisible == 0`, including inherited hidden-parent state. Minimized, obscured, off-screen, or cloaked windows can still report visible.
- Window creation/destruction, visibility, and HWND reuse can race. Message-window traversal cycles return `Interrupted` for retry; other failures return no partial data.
- HWNDs are USER objects, separate from `handle_type_counts`. Never wrap them in `OwnedHandle` or call `CloseHandle`. Enumeration does not close, change, or message target windows.

## Privileges and kernel handles

- Privileges include `SE_PRIVILEGE_ENABLED` and exclude `SE_PRIVILEGE_REMOVED`. Default-enabled/used flags alone do not qualify. Names come from `LookupPrivilegeNameW` in native order; no enabled entries yields an empty vector.
- Privilege buffers are aligned `Vec<u32>`, validate lengths/counts, and allow at most three data-query attempts. Name resolution failure returns an error rather than a partial list; the separate token is closed.
- Handle counting takes one native snapshot, counts type indices, and resolves names through the object-type catalog. It does not query individual handle names or require `PROCESS_DUP_HANDLE`.
- Every snapshot entry counts, including duplicate references to one object. Missing map keys mean zero; use `counts.get("File").copied().unwrap_or(0)`.
- Both handle/type buffers use initialized pointer-aligned storage, fallible reservation, and at most eight grow/query attempts. Validate counts, spans, indices, and UTF-16 pointers; unresolved types/malformed data return an error. Empty success returns an empty map.

## Errors and snapshot limits

[ErrorHandle](../../../ErrorHandle/README.md) preserves native failures. `print_errors = false` suppresses reporting without changing results.

The boolean elevation helper reports through the same handlers but returns `false` for every failure instead of returning an error. The table below describes the other queries.

| Failure | Result |
| --- | --- |
| Native object/process/token query | Typed `NtStatusError` with original NTSTATUS/mapped Win32 code. |
| Native export resolution, privilege-name or SID conversion failure | Win32-backed `io::Error`. |
| Invalid lengths/records/SID spans/name UTF-16/parameters/addresses, unresolved handle types, missing successful token handle | `InvalidData` |
| Fallible buffer reservation | `OutOfMemory` |
| Successful short parameter read | `UnexpectedEof` |
| Exhausted native buffer retries | Last native buffer-size failure. |
| Account-name lookup | Success with SID and both names empty; optional error reporting. |
| Window API failure | Win32 error, or `Other` when enumeration fails without a code. |
| Message-window traversal cycle | `Interrupted`; retry. |

Queries/reads are separate, not an atomic snapshot. Counts, tokens, IDs, PEB fields, and windows can change; retained metadata keeps neither target resources nor address/identifier validity alive.

## Example and verification

Optional test for [src/main.rs](../../../main.rs), using its existing test-only module declarations:

```rust
#[test]
fn inspect_generic_process() -> std::io::Result<()>
{
    use crate::process_handle_tests::open_process;
    use crate::process_telemetry_tests::collect_process_data;
    use std::os::windows::io::AsHandle;
    use windows_sys::Win32::System::Threading::{PROCESS_QUERY_INFORMATION, PROCESS_VM_READ};

    let process_id = std::process::id();
    let handle = open_process(process_id, PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, false)?;
    let data = collect_process_data(handle.as_handle(), false)?;
    drop(handle);

    assert_eq!(data.process.process_id, process_id as usize);
    println!("{data:#?}");
    Ok(())
}
```

`cargo test process_account -- --nocapture` runs the existing three account tests: independent Win32 SID comparison, denied query access, and full collection/owned retention. They print the current test account. Unresolvable names are not simulated. Full collection needs desktop enumeration access; current-process access does not require elevation.

`cargo test process_elevation` compares the helper with Win32 `GetTokenInformation(TokenElevation)` for the current process and checks that a process handle without query access returns `false`. Run from both ordinary and elevated terminals to exercise both token states; the tests do not request elevation themselves.

After adding the optional example, `cargo test inspect_generic_process -- --nocapture` prints every field. `cargo check --tests` checks compilation. Manually exercise window ownership, nested children, message-only windows, hidden-parent inheritance, and PID filtering.

## References

[Token elevation flag](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-token_elevation).

[Object queries](https://learn.microsoft.com/en-us/windows/win32/api/winternl/nf-winternl-ntqueryobject), [process queries](https://learn.microsoft.com/en-us/windows/win32/api/winternl/nf-winternl-ntqueryinformationprocess), [native token access](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ntopenprocesstoken), [token queries](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ntqueryinformationtoken), [SID conversion](https://learn.microsoft.com/en-us/windows/win32/api/sddl/nf-sddl-convertsidtostringsidw), [account lookup](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-lookupaccountsidw), [Event 4688](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4688).

[Privilege attributes](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-token_privileges), [privilege names](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-lookupprivilegenamew), [process/handle layouts](https://github.com/winsiderss/phnt/blob/master/ntpsapi.h), [object types](https://github.com/winsiderss/phnt/blob/master/ntobapi.h), [process parameters](https://github.com/winsiderss/phnt/blob/master/ntrtl.h), [WoW64 layouts](https://github.com/winsiderss/phnt/blob/master/ntwow64.h), [x64 parameters](https://www.vergiliusproject.com/kernels/x64/windows-11/24h2/_RTL_USER_PROCESS_PARAMETERS).

[EnumWindows](https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-enumwindows), [EnumChildWindows](https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-enumchildwindows), [FindWindowExW](https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-findwindowexw), [visibility](https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-iswindowvisible).
