use std::process::ExitCode;

#[path = "ETW/mod.rs"]
mod etw;

#[path = "ErrorHandle/mod.rs"]
mod error_handle;

#[allow(dead_code, reason = "Machine security is a standalone snapshot for client telemetry.")]
#[path = "PlayerOne/MachineSecurity/data.rs"]
mod machine_security;

#[allow(dead_code, reason = "Machine resource is a standalone snapshot for client telemetry.")]
#[path = "PlayerOne/MachineResource/data.rs"]
mod machine_resource;

#[allow(dead_code, reason = "Generic self-protections are available for startup hardening and are not yet wired into main.")]
#[path = "Protections/Generic/data.rs"]
mod generic_protections;

#[cfg(test)]
#[path = "ProcessDirectives/imports.rs"]
mod process_imports;

#[cfg(test)]
#[allow(dead_code, reason = "The standalone process-handle component is intentionally not wired into the ETW flow.")]
#[path = "ProcessDirectives/handle.rs"]
mod process_handle_tests;

#[cfg(test)]
#[allow(dead_code, reason = "Generic telemetry helpers are compiled for validation but are intentionally not wired into the ETW flow.")]
#[path = "ProcessDirectives/Telementry/Generic/data.rs"]
mod process_telemetry_tests;

#[cfg(test)]
#[allow(dead_code, reason = "PE telemetry helpers are compiled for validation but are intentionally not wired into the ETW flow.")]
#[path = "ProcessDirectives/Telementry/PE/data.rs"]
mod process_pe_tests;

#[cfg(test)]
#[allow(dead_code, reason = "Memory telemetry is available for standalone collection and is not wired into the ETW flow.")]
#[path = "ProcessDirectives/Telementry/Advanced/Memory/data.rs"]
mod process_memory_tests;

#[cfg(test)]
#[allow(dead_code, reason = "Section signature telemetry is available for standalone collection and is not wired into the ETW flow.")]
#[path = "ProcessDirectives/Telementry/Advanced/Signatures/data.rs"]
mod process_signature_tests;



fn main() -> ExitCode
{
    match etw::monitor_process_starts(true)
    {
        Ok(()) => ExitCode::SUCCESS,

        Err(_) => ExitCode::FAILURE,
    }
}
