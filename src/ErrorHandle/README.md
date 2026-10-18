# Error handling

[mod.rs](mod.rs) is `crate::error_handle`; [error_map.rs](error_map.rs) owns description maps. Windows x64; diagnostics go to stderr.

## API selection

Check the API's success contract before handling a failure. All handlers take `context: &str` and `print_to_console: bool`; context labels output and is not retained in the error.

| Function | Error input | Return / use |
| --- | --- | --- |
| `handle_std_error(error, context, print_to_console)` | `&(dyn Error + 'static)` | `io::Result<()>` for the console write only; retain/return the original error separately. |
| `handle_win32_error(code, context, print_to_console)` | `u32` explicit failed Win32 status | `io::Error` preserving the raw code. |
| `handle_last_error(context, print_to_console)` | Captures `GetLastError` | Same Win32 error; call immediately after an API failure documented to use last-error. |
| `handle_ntstatus_error(status, context, print_to_console)` | `NTSTATUS` | Classified `io::Error` with typed `NtStatusError` payload. Pass the returned status, not last-error. |
| `win32_description(code: u32)` | Win32 code | Owned `String`; native message or numeric fallback, no reporting. |

Examples: `StartTraceW` returns its status directly; use `handle_win32_error`. `OpenTraceW` uses a failure sentinel plus last-error. Native query callers treat `status < 0` as failure.

`print_to_console = false` preserves errors and failure results. Suppressed `handle_std_error` returns `Ok(())` without formatting. Win32/NTSTATUS handlers retain the operation error even if reporting fails.

## Native codes

| Error | Representation |
| --- | --- |
| Win32 | `io::Error::from_raw_os_error(code as i32)`; `raw_os_error()` retains the code. Cast high-bit signed values back to `u32`. |
| NTSTATUS | `NtStatusError { status: NTSTATUS, win32_code: u32 }`; original status plus `RtlNtStatusToDosError` conversion. Converted code supplies `ErrorKind`; enclosing `raw_os_error()` is `None`. |

`NtStatusError` implements `Debug`, `Display`, and `Error`. Retrieve it with:

```rust
let native = error.get_ref().and_then(|e| e.downcast_ref::<crate::error_handle::NtStatusError>());
```

Formatting uses the original NTSTATUS, so distinct statuses remain distinguishable even when mapped to the same Win32 code. An unmapped conversion can be `ERROR_MR_MID_NOT_FOUND`; the original status remains intact.

## Description lookup

Public `error_map` exports:

| Item | Type / signature |
| --- | --- |
| `IO_ERROR_DESCRIPTIONS` | `&[(ErrorKind, &str)]`; 39 mapped kinds. |
| `NTSTATUS_DESCRIPTIONS` | `&[(NTSTATUS, &str, &str)]`; 52 common statuses. |
| `io_error_description` | `fn(ErrorKind) -> &'static str`; unlisted-kind fallback. |
| `ntstatus_details` | `fn(NTSTATUS) -> Option<(&'static str, &'static str)>`; symbolic name and description. |

- The focused NTSTATUS map covers common process/memory/file/security/wait/exception statuses; aliases use one canonical entry. Presence in the map does not imply failure.
- Unlisted NTSTATUS values use the loaded `ntdll.dll` message catalog; Win32 codes use the system catalog.
- `FormatMessageW` uses system language selection, ignores inserts, trims messages, and frees native allocations with `LocalFree`. Borrowed module handles are not freed.
- Unknown/application/module-specific/HRESULT values can lack catalog messages; numeric fallbacks retain the code.
- Catalog lookups and enabled standard-error reporting preserve the calling thread's last-error value.

## Diagnostics and verification

Reports include context, category, and descriptions. Win32 errors include decimal/hex codes. Native example:

```text
NTSTATUS 0xC000000B (STATUS_INVALID_CID, Win32 87): The supplied process or thread identifier is invalid.
```

Cause traversal stops after 16 links and notes remaining causes, bounding cyclic chains.

`cargo test error_handle::tests` covers suppression, last-error capture/preservation, native-code retention, same-mapping/different-status descriptions, catalog fallback, high-bit codes, standard errors, cause cycles, and console failures. No administrator permissions needed.

References: [NTSTATUS conversion](https://learn.microsoft.com/en-us/windows/win32/api/winternl/nf-winternl-rtlntstatustodoserror), [message catalogs](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-formatmessagew).
