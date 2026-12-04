# RosaryEDR

Windows x64 Rust tools for defensive security research. The executable monitors new process starts through ETW; process-handle, import, Generic, PE, Memory, and Signatures components currently compile only in test builds.

## Build and verify

Requires Windows 10+ x64, stable Rust, and MSVC C++ Build Tools with a Windows SDK. [Windows toolchain setup](https://rust-lang.github.io/rustup/installation/windows-msvc.html).

- `rust-toolchain.toml` selects stable x64 MSVC; `.cargo/config.toml` selects `x86_64-pc-windows-msvc`.
- Rust 2024; Win32/native bindings use `windows-sys` 0.61.2. Enabled features live in [Cargo.toml](Cargo.toml).
- Commit `Cargo.lock`. Generated `target/` artifacts are ignored. Updating stable requires an explicit `rustup update stable`.

```powershell
cargo build
cargo test
cargo clippy --all-targets -- -D warnings
cargo run
```

Live monitoring requires Administrator PowerShell or equivalent ETW permissions. Tests need no administrator privileges; full Generic collection needs a desktop where `EnumWindows` works. Add `--offline` to Cargo commands to use cached dependencies only.

Use `cargo build --release` for optimization. Binaries are `target\x86_64-pc-windows-msvc\{debug,release}\rosaryedr.exe`.

## Documentation map

Read this index, then only the relevant component guide. API contracts, returned fields, limits, examples, and references belong in that component's README; link to them instead of repeating them upstream.

| Component | Source | Contract |
| --- | --- | --- |
| Entry point | [main.rs](src/main.rs) | Calls `etw::monitor_process_starts(true)`; returns success/failure exit code. |
| ETW | [ETW/mod.rs](src/ETW/mod.rs) | [Session, decoding, shutdown](src/ETW/README.md) |
| Errors | [ErrorHandle/mod.rs](src/ErrorHandle/mod.rs) | [Handler selection and native codes](src/ErrorHandle/README.md) |
| Client machine security | [data.rs](src/PlayerOne/MachineSecurity/data.rs) | [In-memory snapshot and query helpers](src/PlayerOne/MachineSecurity/README.md) for Secure Boot, Windows version, TPM, hypervisor presence, antivirus providers with product GUIDs, and Windows Explorer SmartScreen. Registry queries check each key before reading values or enumerating subkeys. |
| Client machine resources | [data.rs](src/PlayerOne/MachineResource/data.rs) | [In-memory snapshot and query helpers](src/PlayerOne/MachineResource/README.md) for available CPU, available RAM, OS system drive, disk space, battery/AC state, active power scheme, and effective Windows power mode. |
| Generic protections | [data.rs](src/Protections/Generic/data.rs) | [Process self-protection mitigations](src/Protections/Generic/README.md) via `SetProcessMitigationPolicy` (`ProcessDynamicCodePolicy`, `ProcessSignaturePolicy`, `ProcessExtensionPointDisablePolicy`) with tunable flags in [config.rs](src/Protections/Generic/config.rs) and per-policy Win32 status readback. |
| Process handles | [handle.rs](src/ProcessDirectives/handle.rs) | See below. |
| Native imports | [imports.rs](src/ProcessDirectives/imports.rs) | See below. |
| Telemetry | [Telementry/](src/ProcessDirectives/Telementry/README.md) | [Generic records](src/ProcessDirectives/Telementry/Generic/README.md) |
| PE telemetry | [PE/data.rs](src/ProcessDirectives/Telementry/PE/data.rs) | [PE metadata and validation](src/ProcessDirectives/Telementry/PE/README.md). [PE/consts.rs](src/ProcessDirectives/Telementry/PE/consts.rs) holds PEB offsets, the section-count limit, and signature bytes. |
| Advanced memory | [data.rs](src/ProcessDirectives/Telementry/Advanced/Memory/data.rs) | [Filtered committed region discovery, access classifications, selection, `ScanScratch`, and shared readers](src/ProcessDirectives/Telementry/Advanced/Memory/README.md); [config.rs](src/ProcessDirectives/Telementry/Advanced/Memory/config.rs) toggles scanned region types/executability and [consts.rs](src/ProcessDirectives/Telementry/Advanced/Memory/consts.rs) configures streaming read/buffer limits. |
| IAT | [data.rs](src/ProcessDirectives/Telementry/Advanced/Memory/IAT/data.rs) | [Selected API imports, slot locations, unresolved names, and scan limits](src/ProcessDirectives/Telementry/Advanced/Memory/IAT/README.md); consumes collected `MemoryData` image metadata. |
| Advanced signatures | [data.rs](src/ProcessDirectives/Telementry/Advanced/Signatures/data.rs) | [Reusable generic byte-pattern lists](src/ProcessDirectives/Telementry/Advanced/Signatures/README.md) compare exact/masked arrays against local buffers or caller-selected memory regions. Optional IDA/x64dbg text normalizes once; Memory owns discovery and reads. |

`Telementry` is the existing directory spelling. Source style and change requirements are in [AGENTS.md](AGENTS.md).

Generic collection includes `ProcessData.is_elevated`. The standalone `helpers::is_process_elevated(handle, print_errors)` returns a plain `bool` from the primary token: true when elevated, false when unelevated or the query fails. See [Generic telemetry](src/ProcessDirectives/Telementry/Generic/README.md#process-elevation) for access requirements and diagnostics.

## Runtime

`cargo run` listens until Ctrl+C/Ctrl+Break. Start another application to generate:

```text
Process started: PID=1234 ParentPID=5678 Image=\\Device\\HarddiskVolume3\\Windows\\System32\\cmd.exe
```

The provider supplies the image path; backslashes/control characters are escaped. Existing processes are not enumerated. Generic/PE/Memory collection is not wired into ETW callbacks.

## Process handles

`open_process(process_id: u32, desired_access: PROCESS_ACCESS_RIGHTS, print_errors: bool) -> io::Result<OwnedHandle>`

- Uses `ntdll!NtOpenProcess` with sized `OBJECT_ATTRIBUTES`, PID in `CLIENT_ID`, and no inheritance flag.
- Returns a real, non-inheritable owned handle; dropping it closes it. Borrow with `AsHandle`; native calls can use `AsRawHandle` while the owner lives.
- Request only needed rights: basic metadata `PROCESS_QUERY_LIMITED_INFORMATION`; reads `PROCESS_VM_READ`; full Generic collection `PROCESS_QUERY_INFORMATION | PROCESS_VM_READ`.
- Empty access mask: `InvalidInput`. Native failure: preserved NTSTATUS/mapped Win32 code with PID/access context. Windows enforces target access restrictions.
- `print_errors` controls reporting, not success/failure.

References: [NtOpenProcess](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-ntopenprocess), [OwnedHandle](https://doc.rust-lang.org/std/os/windows/io/struct.OwnedHandle.html).

## Native imports

`process_apis(print_errors: bool) -> io::Result<&'static ProcessApis>` exposes `nt_read_virtual_memory: NtReadVirtualMemory`:

```rust
unsafe extern "system" fn(HANDLE, *const c_void, *mut c_void, usize, *mut usize) -> NTSTATUS
```

`imports.rs` resolves the fixed export from loaded `ntdll.dll` with `GetProcAddress`, pins it with `GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_PIN)`, and caches the complete table or original Win32 failure in `OnceLock`. Each caller controls reporting of cached failures.

No arbitrary DLL/export input is accepted. Extend the table only for required process/token APIs, using exact typed signatures; use existing `windows-sys` bindings directly when available.

References: [GetProcAddress](https://learn.microsoft.com/en-us/windows/win32/api/libloaderapi/nf-libloaderapi-getprocaddress), [module lifetime](https://learn.microsoft.com/en-us/windows/win32/api/libloaderapi/nf-libloaderapi-getmodulehandleexw).
