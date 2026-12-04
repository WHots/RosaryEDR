/// Applies ProcessDynamicCodePolicy (Arbitrary Code Guard) when true; skips the call when false.
pub const ENABLE_DYNAMIC_CODE_POLICY: bool = true;

/// Blocks new dynamic executable allocations and RW-to-RX/RWX transitions inside this process.
pub const PROHIBIT_DYNAMIC_CODE: bool = true;

/// Allows individual threads to opt out of ACG via SetThreadInformation; keep false for maximum hardening.
pub const ALLOW_THREAD_OPT_OUT: bool = false;

/// Allows external non-AppContainer processes to relax ACG settings; keep false for maximum hardening.
pub const ALLOW_REMOTE_DOWNGRADE: bool = false;

/// Logs dynamic code violations without blocking; mutually exclusive with PROHIBIT_DYNAMIC_CODE.
pub const AUDIT_PROHIBIT_DYNAMIC_CODE: bool = false;

/// Applies ProcessSignaturePolicy (binary signature enforcement) when true; skips the call when false.
pub const ENABLE_SIGNATURE_POLICY: bool = true;

/// Blocks loading any DLL/image not signed by Microsoft.
pub const MICROSOFT_SIGNED_ONLY: bool = true;

/// Blocks loading any DLL/image not signed by the Windows Store.
pub const STORE_SIGNED_ONLY: bool = false;

/// Allows Microsoft, Windows Store, and WHQL-signed binaries when enabled alongside signature enforcement.
pub const MITIGATION_OPT_IN: bool = false;

/// Audits non-Microsoft-signed image loads without blocking; mutually exclusive with MICROSOFT_SIGNED_ONLY.
pub const AUDIT_MICROSOFT_SIGNED_ONLY: bool = false;

/// Audits non-Store-signed image loads without blocking; mutually exclusive with STORE_SIGNED_ONLY.
pub const AUDIT_STORE_SIGNED_ONLY: bool = false;

/// Applies ProcessExtensionPointDisablePolicy when true; skips the call when false.
pub const ENABLE_EXTENSION_POINT_DISABLE_POLICY: bool = true;

/// Disables legacy extension-point DLL injection (AppInit_DLLs, global SetWindowsHookEx, Winsock LSPs).
pub const DISABLE_EXTENSION_POINTS: bool = true;

/// Rejects invalid or contradictory mitigation flag combinations at compile time.
const _: () =
{
    assert!(!ENABLE_DYNAMIC_CODE_POLICY || PROHIBIT_DYNAMIC_CODE || AUDIT_PROHIBIT_DYNAMIC_CODE, "ENABLE_DYNAMIC_CODE_POLICY requires PROHIBIT_DYNAMIC_CODE or AUDIT_PROHIBIT_DYNAMIC_CODE.");
    assert!(!(PROHIBIT_DYNAMIC_CODE && AUDIT_PROHIBIT_DYNAMIC_CODE), "PROHIBIT_DYNAMIC_CODE and AUDIT_PROHIBIT_DYNAMIC_CODE cannot both be enabled.");
    assert!(PROHIBIT_DYNAMIC_CODE || (!ALLOW_THREAD_OPT_OUT && !ALLOW_REMOTE_DOWNGRADE), "ALLOW_THREAD_OPT_OUT and ALLOW_REMOTE_DOWNGRADE require PROHIBIT_DYNAMIC_CODE.");
    assert!(!ENABLE_SIGNATURE_POLICY || MICROSOFT_SIGNED_ONLY || STORE_SIGNED_ONLY || MITIGATION_OPT_IN || AUDIT_MICROSOFT_SIGNED_ONLY || AUDIT_STORE_SIGNED_ONLY, "ENABLE_SIGNATURE_POLICY requires at least one signature flag.");
    assert!(!(MICROSOFT_SIGNED_ONLY && AUDIT_MICROSOFT_SIGNED_ONLY), "MICROSOFT_SIGNED_ONLY and AUDIT_MICROSOFT_SIGNED_ONLY cannot both be enabled.");
    assert!(!(STORE_SIGNED_ONLY && AUDIT_STORE_SIGNED_ONLY), "STORE_SIGNED_ONLY and AUDIT_STORE_SIGNED_ONLY cannot both be enabled.");
    assert!(!ENABLE_EXTENSION_POINT_DISABLE_POLICY || DISABLE_EXTENSION_POINTS, "ENABLE_EXTENSION_POINT_DISABLE_POLICY requires DISABLE_EXTENSION_POINTS.");
};
