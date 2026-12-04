use std::io;
use std::mem::size_of;
use windows_sys::Win32::Foundation::{ERROR_SUCCESS, GetLastError};
use windows_sys::Win32::System::SystemServices::{PROCESS_MITIGATION_BINARY_SIGNATURE_POLICY, PROCESS_MITIGATION_BINARY_SIGNATURE_POLICY_0, PROCESS_MITIGATION_DYNAMIC_CODE_POLICY, PROCESS_MITIGATION_DYNAMIC_CODE_POLICY_0, PROCESS_MITIGATION_EXTENSION_POINT_DISABLE_POLICY, PROCESS_MITIGATION_EXTENSION_POINT_DISABLE_POLICY_0};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, GetProcessMitigationPolicy, PROCESS_MITIGATION_POLICY, ProcessDynamicCodePolicy, ProcessExtensionPointDisablePolicy, ProcessSignaturePolicy, SetProcessMitigationPolicy};

use super::config::{ALLOW_REMOTE_DOWNGRADE, ALLOW_THREAD_OPT_OUT, AUDIT_MICROSOFT_SIGNED_ONLY, AUDIT_PROHIBIT_DYNAMIC_CODE, AUDIT_STORE_SIGNED_ONLY, DISABLE_EXTENSION_POINTS, ENABLE_DYNAMIC_CODE_POLICY, ENABLE_EXTENSION_POINT_DISABLE_POLICY, ENABLE_SIGNATURE_POLICY, MICROSOFT_SIGNED_ONLY, MITIGATION_OPT_IN, PROHIBIT_DYNAMIC_CODE, STORE_SIGNED_ONLY};
use super::consts::{DYNAMIC_CODE_ALLOW_REMOTE_DOWNGRADE, DYNAMIC_CODE_ALLOW_THREAD_OPT_OUT, DYNAMIC_CODE_AUDIT_PROHIBIT, DYNAMIC_CODE_PROHIBIT, EXTENSION_POINT_DISABLE, SIGNATURE_AUDIT_MICROSOFT_SIGNED_ONLY, SIGNATURE_AUDIT_STORE_SIGNED_ONLY, SIGNATURE_MICROSOFT_SIGNED_ONLY, SIGNATURE_MITIGATION_OPT_IN, SIGNATURE_STORE_SIGNED_ONLY};
use super::{DynamicCodeFlags, ExtensionPointFlags, PolicyOutcome, PolicyStatus, SignaturePolicyFlags};
use crate::error_handle::handle_win32_error;

/// Applies ProcessDynamicCodePolicy according to config.rs, reads back active flags, and returns the Win32 status.
/// SAFETY: PROCESS_MITIGATION_DYNAMIC_CODE_POLICY matches the exact Windows SDK layout and byte size expected for ProcessDynamicCodePolicy.
pub fn apply_dynamic_code_policy(print_errors: bool) -> PolicyStatus<DynamicCodeFlags>
{
    let requested = dynamic_code_from_config();

    if !ENABLE_DYNAMIC_CODE_POLICY
    {
        return PolicyStatus
        {
            enabled_in_config: false,
            outcome: PolicyOutcome::Skipped,
            win32_status: ERROR_SUCCESS,
            requested,
            active: query_dynamic_code_policy(print_errors).ok(),
        };
    }

    let policy = PROCESS_MITIGATION_DYNAMIC_CODE_POLICY
    {
        Anonymous: PROCESS_MITIGATION_DYNAMIC_CODE_POLICY_0 { Flags: requested.raw_flags },
    };
    let win32_status = unsafe { set_policy_raw(ProcessDynamicCodePolicy, &policy, "Applying ProcessDynamicCodePolicy", print_errors) };
    let outcome = if win32_status == ERROR_SUCCESS
    {
        PolicyOutcome::Applied
    }
    else
    {
        PolicyOutcome::Failed
    };

    PolicyStatus
    {
        enabled_in_config: true,
        outcome,
        win32_status,
        requested,
        active: query_dynamic_code_policy(false).ok(),
    }
}


/// Applies ProcessSignaturePolicy according to config.rs, reads back active flags, and returns the Win32 status.
/// SAFETY: PROCESS_MITIGATION_BINARY_SIGNATURE_POLICY matches the exact Windows SDK layout and byte size expected for ProcessSignaturePolicy.
pub fn apply_signature_policy(print_errors: bool) -> PolicyStatus<SignaturePolicyFlags>
{
    let requested = signature_from_config();

    if !ENABLE_SIGNATURE_POLICY
    {
        return PolicyStatus
        {
            enabled_in_config: false,
            outcome: PolicyOutcome::Skipped,
            win32_status: ERROR_SUCCESS,
            requested,
            active: query_signature_policy(print_errors).ok(),
        };
    }

    let policy = PROCESS_MITIGATION_BINARY_SIGNATURE_POLICY
    {
        Anonymous: PROCESS_MITIGATION_BINARY_SIGNATURE_POLICY_0 { Flags: requested.raw_flags },
    };
    let win32_status = unsafe { set_policy_raw(ProcessSignaturePolicy, &policy, "Applying ProcessSignaturePolicy", print_errors) };
    let outcome = if win32_status == ERROR_SUCCESS
    {
        PolicyOutcome::Applied
    }
    else
    {
        PolicyOutcome::Failed
    };

    PolicyStatus
    {
        enabled_in_config: true,
        outcome,
        win32_status,
        requested,
        active: query_signature_policy(false).ok(),
    }
}


/// Applies ProcessExtensionPointDisablePolicy according to config.rs, reads back active flags, and returns the Win32 status.
/// SAFETY: PROCESS_MITIGATION_EXTENSION_POINT_DISABLE_POLICY matches the exact Windows SDK layout and byte size expected for ProcessExtensionPointDisablePolicy.
pub fn apply_extension_point_disable_policy(print_errors: bool) -> PolicyStatus<ExtensionPointFlags>
{
    let requested = extension_point_from_config();

    if !ENABLE_EXTENSION_POINT_DISABLE_POLICY
    {
        return PolicyStatus
        {
            enabled_in_config: false,
            outcome: PolicyOutcome::Skipped,
            win32_status: ERROR_SUCCESS,
            requested,
            active: query_extension_point_disable_policy(print_errors).ok(),
        };
    }

    let policy = PROCESS_MITIGATION_EXTENSION_POINT_DISABLE_POLICY
    {
        Anonymous: PROCESS_MITIGATION_EXTENSION_POINT_DISABLE_POLICY_0 { Flags: requested.raw_flags },
    };
    let win32_status = unsafe { set_policy_raw(ProcessExtensionPointDisablePolicy, &policy, "Applying ProcessExtensionPointDisablePolicy", print_errors) };
    let outcome = if win32_status == ERROR_SUCCESS
    {
        PolicyOutcome::Applied
    }
    else
    {
        PolicyOutcome::Failed
    };

    PolicyStatus
    {
        enabled_in_config: true,
        outcome,
        win32_status,
        requested,
        active: query_extension_point_disable_policy(false).ok(),
    }
}


/// Queries the current process's active ProcessDynamicCodePolicy flags from Windows.
/// SAFETY: GetProcessMitigationPolicy writes one sized PROCESS_MITIGATION_DYNAMIC_CODE_POLICY for the live current pseudo-handle.
pub fn query_dynamic_code_policy(print_errors: bool) -> io::Result<DynamicCodeFlags>
{
    let raw: PROCESS_MITIGATION_DYNAMIC_CODE_POLICY = unsafe { get_policy_raw(ProcessDynamicCodePolicy, "Querying ProcessDynamicCodePolicy", print_errors) }?;
    Ok(decode_dynamic_code_flags(unsafe { raw.Anonymous.Flags }))
}


/// Queries the current process's active ProcessSignaturePolicy flags from Windows.
/// SAFETY: GetProcessMitigationPolicy writes one sized PROCESS_MITIGATION_BINARY_SIGNATURE_POLICY for the live current pseudo-handle.
pub fn query_signature_policy(print_errors: bool) -> io::Result<SignaturePolicyFlags>
{
    let raw: PROCESS_MITIGATION_BINARY_SIGNATURE_POLICY = unsafe { get_policy_raw(ProcessSignaturePolicy, "Querying ProcessSignaturePolicy", print_errors) }?;
    Ok(decode_signature_flags(unsafe { raw.Anonymous.Flags }))
}


/// Queries the current process's active ProcessExtensionPointDisablePolicy flags from Windows.
/// SAFETY: GetProcessMitigationPolicy writes one sized PROCESS_MITIGATION_EXTENSION_POINT_DISABLE_POLICY for the live current pseudo-handle.
pub fn query_extension_point_disable_policy(print_errors: bool) -> io::Result<ExtensionPointFlags>
{
    let raw: PROCESS_MITIGATION_EXTENSION_POINT_DISABLE_POLICY = unsafe { get_policy_raw(ProcessExtensionPointDisablePolicy, "Querying ProcessExtensionPointDisablePolicy", print_errors) }?;
    Ok(decode_extension_point_flags(unsafe { raw.Anonymous.Flags }))
}


/// Queries ProcessDynamicCodePolicy and wraps the active flags and Win32 status in a PolicyStatus record.
pub(super) fn query_dynamic_code_status(print_errors: bool) -> PolicyStatus<DynamicCodeFlags>
{
    build_query_status(ENABLE_DYNAMIC_CODE_POLICY, dynamic_code_from_config(), query_dynamic_code_policy(print_errors))
}


/// Queries ProcessSignaturePolicy and wraps the active flags and Win32 status in a PolicyStatus record.
pub(super) fn query_signature_status(print_errors: bool) -> PolicyStatus<SignaturePolicyFlags>
{
    build_query_status(ENABLE_SIGNATURE_POLICY, signature_from_config(), query_signature_policy(print_errors))
}


/// Queries ProcessExtensionPointDisablePolicy and wraps the active flags and Win32 status in a PolicyStatus record.
pub(super) fn query_extension_point_status(print_errors: bool) -> PolicyStatus<ExtensionPointFlags>
{
    build_query_status(ENABLE_EXTENSION_POINT_DISABLE_POLICY, extension_point_from_config(), query_extension_point_disable_policy(print_errors))
}


/// Converts a standalone query result into a PolicyStatus preserving the Win32 error code when present.
fn build_query_status<T>(enabled_in_config: bool, requested: T, result: io::Result<T>) -> PolicyStatus<T>
{
    match result
    {
        Ok(active) => PolicyStatus
        {
            enabled_in_config,
            outcome: PolicyOutcome::Queried,
            win32_status: ERROR_SUCCESS,
            requested,
            active: Some(active),
        },
        Err(error) => PolicyStatus
        {
            enabled_in_config,
            outcome: PolicyOutcome::Failed,
            win32_status: error.raw_os_error().map_or(u32::MAX, |code| code as u32),
            requested,
            active: None,
        },
    }
}


/// Builds the configured DynamicCodeFlags and bitmask from config.rs toggles.
const fn dynamic_code_from_config() -> DynamicCodeFlags
{
    let mut raw_flags = 0_u32;

    if PROHIBIT_DYNAMIC_CODE
    {
        raw_flags |= DYNAMIC_CODE_PROHIBIT;
    }

    if ALLOW_THREAD_OPT_OUT
    {
        raw_flags |= DYNAMIC_CODE_ALLOW_THREAD_OPT_OUT;
    }

    if ALLOW_REMOTE_DOWNGRADE
    {
        raw_flags |= DYNAMIC_CODE_ALLOW_REMOTE_DOWNGRADE;
    }

    if AUDIT_PROHIBIT_DYNAMIC_CODE
    {
        raw_flags |= DYNAMIC_CODE_AUDIT_PROHIBIT;
    }

    decode_dynamic_code_flags(raw_flags)
}


/// Builds the configured SignaturePolicyFlags and bitmask from config.rs toggles.
const fn signature_from_config() -> SignaturePolicyFlags
{
    let mut raw_flags = 0_u32;

    if MICROSOFT_SIGNED_ONLY
    {
        raw_flags |= SIGNATURE_MICROSOFT_SIGNED_ONLY;
    }

    if STORE_SIGNED_ONLY
    {
        raw_flags |= SIGNATURE_STORE_SIGNED_ONLY;
    }

    if MITIGATION_OPT_IN
    {
        raw_flags |= SIGNATURE_MITIGATION_OPT_IN;
    }

    if AUDIT_MICROSOFT_SIGNED_ONLY
    {
        raw_flags |= SIGNATURE_AUDIT_MICROSOFT_SIGNED_ONLY;
    }

    if AUDIT_STORE_SIGNED_ONLY
    {
        raw_flags |= SIGNATURE_AUDIT_STORE_SIGNED_ONLY;
    }

    decode_signature_flags(raw_flags)
}


/// Builds the configured ExtensionPointFlags and bitmask from config.rs toggles.
const fn extension_point_from_config() -> ExtensionPointFlags
{
    let raw_flags = if DISABLE_EXTENSION_POINTS
    {
        EXTENSION_POINT_DISABLE
    }
    else
    {
        0
    };

    decode_extension_point_flags(raw_flags)
}


/// Decodes raw ProcessDynamicCodePolicy flags into named booleans while keeping the raw bitmask.
const fn decode_dynamic_code_flags(raw_flags: u32) -> DynamicCodeFlags
{
    DynamicCodeFlags
    {
        prohibit_dynamic_code: raw_flags & DYNAMIC_CODE_PROHIBIT != 0,
        allow_thread_opt_out: raw_flags & DYNAMIC_CODE_ALLOW_THREAD_OPT_OUT != 0,
        allow_remote_downgrade: raw_flags & DYNAMIC_CODE_ALLOW_REMOTE_DOWNGRADE != 0,
        audit_prohibit_dynamic_code: raw_flags & DYNAMIC_CODE_AUDIT_PROHIBIT != 0,
        raw_flags,
    }
}


/// Decodes raw ProcessSignaturePolicy flags into named booleans while keeping the raw bitmask.
const fn decode_signature_flags(raw_flags: u32) -> SignaturePolicyFlags
{
    SignaturePolicyFlags
    {
        microsoft_signed_only: raw_flags & SIGNATURE_MICROSOFT_SIGNED_ONLY != 0,
        store_signed_only: raw_flags & SIGNATURE_STORE_SIGNED_ONLY != 0,
        mitigation_opt_in: raw_flags & SIGNATURE_MITIGATION_OPT_IN != 0,
        audit_microsoft_signed_only: raw_flags & SIGNATURE_AUDIT_MICROSOFT_SIGNED_ONLY != 0,
        audit_store_signed_only: raw_flags & SIGNATURE_AUDIT_STORE_SIGNED_ONLY != 0,
        raw_flags,
    }
}


/// Decodes raw ProcessExtensionPointDisablePolicy flags into named booleans while keeping the raw bitmask.
const fn decode_extension_point_flags(raw_flags: u32) -> ExtensionPointFlags
{
    ExtensionPointFlags
    {
        disable_extension_points: raw_flags & EXTENSION_POINT_DISABLE != 0,
        raw_flags,
    }
}


/// Invokes SetProcessMitigationPolicy for one typed mitigation structure and returns ERROR_SUCCESS or the captured Win32 error code.
/// SAFETY: The caller must pair policy with its matching Windows SDK structure T of exact byte length size_of::<T>().
unsafe fn set_policy_raw<T>(policy: PROCESS_MITIGATION_POLICY, value: &T, context: &str, print_errors: bool) -> u32
{
    let succeeded = unsafe { SetProcessMitigationPolicy(policy, (value as *const T).cast(), size_of::<T>()) };

    if succeeded != 0
    {
        return ERROR_SUCCESS;
    }

    let code = unsafe { GetLastError() };
    let _ = handle_win32_error(code, context, print_errors);
    code
}


/// Invokes GetProcessMitigationPolicy on the current process for one typed mitigation structure.
/// SAFETY: The caller must pair policy with its matching Windows SDK structure T of exact byte length size_of::<T>().
unsafe fn get_policy_raw<T: Default>(policy: PROCESS_MITIGATION_POLICY, context: &str, print_errors: bool) -> io::Result<T>
{
    let mut value = T::default();
    let succeeded = unsafe { GetProcessMitigationPolicy(GetCurrentProcess(), policy, (&mut value as *mut T).cast(), size_of::<T>()) };

    if succeeded == 0
    {
        let code = unsafe { GetLastError() };
        return Err(handle_win32_error(code, context, print_errors));
    }

    Ok(value)
}
