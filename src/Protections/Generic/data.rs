use windows_sys::Win32::Foundation::ERROR_SUCCESS;

#[path = "config.rs"]
pub mod config;

#[path = "consts.rs"]
mod consts;

#[path = "helpers.rs"]
pub mod helpers;

/// Decoded ProcessDynamicCodePolicy (ACG) flags and raw Win32 bitmask.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DynamicCodeFlags
{
    pub prohibit_dynamic_code: bool,
    pub allow_thread_opt_out: bool,
    pub allow_remote_downgrade: bool,
    pub audit_prohibit_dynamic_code: bool,
    pub raw_flags: u32,
}

/// Decoded ProcessSignaturePolicy flags and raw Win32 bitmask.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SignaturePolicyFlags
{
    pub microsoft_signed_only: bool,
    pub store_signed_only: bool,
    pub mitigation_opt_in: bool,
    pub audit_microsoft_signed_only: bool,
    pub audit_store_signed_only: bool,
    pub raw_flags: u32,
}

/// Decoded ProcessExtensionPointDisablePolicy flags and raw Win32 bitmask.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ExtensionPointFlags
{
    pub disable_extension_points: bool,
    pub raw_flags: u32,
}

/// Result state for one process mitigation policy operation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PolicyOutcome
{
    Applied,
    Skipped,
    Queried,
    Failed,
}

/// Status code, config toggle state, requested flags, and kernel-reported active flags for one mitigation policy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PolicyStatus<T>
{
    pub enabled_in_config: bool,
    pub outcome: PolicyOutcome,
    pub win32_status: u32,
    pub requested: T,
    pub active: Option<T>,
}


impl<T> PolicyStatus<T>
{
    /// Returns true when the policy applied, queried, or was intentionally skipped with ERROR_SUCCESS.
    pub const fn succeeded(&self) -> bool
    {
        !matches!(self.outcome, PolicyOutcome::Failed) && self.win32_status == ERROR_SUCCESS
    }
}

/// Owned, Copy snapshot of all generic self-protection mitigation policies for the current process.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProcessProtectionStatus
{
    pub dynamic_code: PolicyStatus<DynamicCodeFlags>,
    pub signature: PolicyStatus<SignaturePolicyFlags>,
    pub extension_points: PolicyStatus<ExtensionPointFlags>,
}


impl ProcessProtectionStatus
{
    /// Returns true when every policy either applied cleanly or was intentionally skipped in config.rs.
    pub const fn all_succeeded(&self) -> bool
    {
        self.dynamic_code.succeeded() && self.signature.succeeded() && self.extension_points.succeeded()
    }
}


/// Applies all policies enabled in config.rs to the current process, reads back active kernel flags, and returns per-policy Win32 status codes.
pub fn apply_process_protections(print_errors: bool) -> ProcessProtectionStatus
{
    ProcessProtectionStatus
    {
        dynamic_code: helpers::apply_dynamic_code_policy(print_errors),
        signature: helpers::apply_signature_policy(print_errors),
        extension_points: helpers::apply_extension_point_disable_policy(print_errors),
    }
}


/// Queries the current process's active mitigation flags without modifying any policy state.
pub fn query_process_protections(print_errors: bool) -> ProcessProtectionStatus
{
    ProcessProtectionStatus
    {
        dynamic_code: helpers::query_dynamic_code_status(print_errors),
        signature: helpers::query_signature_status(print_errors),
        extension_points: helpers::query_extension_point_status(print_errors),
    }
}
