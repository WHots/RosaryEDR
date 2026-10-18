# ETW process-start monitoring

[mod.rs](mod.rs), loaded as `crate::etw` by [main.rs](../main.rs), owns the real-time controller and consumer. Windows x64; `windows-sys`.

## API and output

`monitor_process_starts(print_errors: bool) -> io::Result<()>` blocks until Ctrl+C/Ctrl+Break or a processing failure. One active monitor per process; concurrent calls are unsupported.

- `true` enables error/event-loss diagnostics to stderr. `false` still returns errors and prints startup/successful events.
- Startup/`ProcessTrace` failures return `Err`. Decode/output callback failures are reported and monitoring continues.
- Events are printed; no public record stream is exposed. Generic/PE telemetry is not invoked.

```text
Process started: PID=1234 ParentPID=5678 Image=\\Device\\HarddiskVolume3\\Windows\\System32\\cmd.exe
```

## Session configuration

| Setting | Value |
| --- | --- |
| Name | `RosaryEDR-ProcessStart` |
| Provider | `Microsoft-Windows-Kernel-Process` |
| GUID | `22fb2cd6-0e7b-422b-a0c7-2fad1fd0e716` |
| Keyword / level / event | `0x10` / `TRACE_LEVEL_INFORMATION` / `1` (ProcessStart) |
| Session flags | `EVENT_TRACE_REAL_TIME_MODE \| EVENT_TRACE_NO_PER_PROCESSOR_BUFFERING` |
| Consumer flags | `PROCESS_TRACE_MODE_REAL_TIME \| PROCESS_TRACE_MODE_EVENT_RECORD` |
| Buffers / flush | 64 KiB; minimum 4, maximum 64; 1 second. |

The callback checks provider GUID and event ID. Only newly delivered starts are observed; no existing-process enumeration or process-exit collection.

## Lifecycle

`StartTraceW -> OpenTraceW -> SetConsoleCtrlHandler -> EnableTraceEx2 -> ProcessTrace`.

- `StartTraceW` must create the session. An existing session is neither adopted nor stopped.
- A `TraceSession` guard owns cleanup: unregister handler, close consumer, stop controller through `ControlTraceW`. Later startup failures release acquired resources.
- Ctrl+C/Break sets the stop flag and closes the consumer. Atomic ownership transfer prevents double-close.
- After an explicit stop, `ERROR_CANCELLED`/`ERROR_INVALID_HANDLE` from `ProcessTrace` count as normal shutdown.
- Cleanup occurs in `Drop`; enabled diagnostics report failures without replacing the monitor's return value.
- Startup-message write failure returns an error and cleans up. Access-denied/already-existing sessions return their Win32 errors with guidance.

## Decoding

Private owned `ProcessStart` fields:

| Field | Type | TDH payload property |
| --- | --- | --- |
| `process_id` | `u32` | `ProcessID` |
| `parent_process_id` | `u32` | `ParentProcessID` |
| `image_name` | `String` | `ImageName` |

PIDs come from payload properties, not the event header PID. TDH resolves manifest names instead of fixed offsets. Image decoding uses `TdhGetPropertySize`, rejects missing payloads, lengths below 2, odd/oversized lengths, and missing null termination; converts via `String::from_utf16_lossy`.

Event/payload pointers live only during the callback; no borrowed pointer is retained. `escape_debug()` escapes the image name. Provider device paths are not translated to drive letters.

## Run, shutdown, and loss

Run `cargo run` from Administrator PowerShell or an account with equivalent session/provider permissions. Start another application, then Ctrl+C/Break to stop normally.

After forced termination, confirm no monitor remains before stopping an orphaned session from Administrator PowerShell:

```powershell
logman stop RosaryEDR-ProcessStart -ets
```

Synchronous decoding/output can fall behind at high event rates. Successful session stop checks loss counters; nonzero lost-event/real-time-buffer counts print when reporting is enabled. A successful monitor result does not prove every event was decoded, printed, or delivered.

## Verification and references

`cargo test etw::tests` checks installed TDH decoding for version 0/1 payloads, payload/header PID differences, Unicode, and missing/truncated data. It does not start a live session or require administrator permissions. Verify live capture, console shutdown, and cleanup manually.

[ETW overview](https://learn.microsoft.com/en-us/windows/win32/etw/about-event-tracing), [TDH properties](https://learn.microsoft.com/en-us/windows/win32/api/tdh/nf-tdh-tdhgetproperty).
