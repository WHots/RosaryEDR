/// Bit 0 of PROCESS_MITIGATION_DYNAMIC_CODE_POLICY.Flags: blocks dynamic code creation and executable page modification (ACG).
pub(super) const DYNAMIC_CODE_PROHIBIT: u32 = 1 << 0;

/// Bit 1 of PROCESS_MITIGATION_DYNAMIC_CODE_POLICY.Flags: allows individual threads to opt out via SetThreadInformation.
pub(super) const DYNAMIC_CODE_ALLOW_THREAD_OPT_OUT: u32 = 1 << 1;

/// Bit 2 of PROCESS_MITIGATION_DYNAMIC_CODE_POLICY.Flags: allows non-AppContainer processes to downgrade dynamic code settings remotely.
pub(super) const DYNAMIC_CODE_ALLOW_REMOTE_DOWNGRADE: u32 = 1 << 2;

/// Bit 3 of PROCESS_MITIGATION_DYNAMIC_CODE_POLICY.Flags: audits dynamic code violations instead of blocking them.
pub(super) const DYNAMIC_CODE_AUDIT_PROHIBIT: u32 = 1 << 3;

/// Bit 0 of PROCESS_MITIGATION_BINARY_SIGNATURE_POLICY.Flags: restricts image loads to Microsoft-signed binaries.
pub(super) const SIGNATURE_MICROSOFT_SIGNED_ONLY: u32 = 1 << 0;

/// Bit 1 of PROCESS_MITIGATION_BINARY_SIGNATURE_POLICY.Flags: restricts image loads to Windows Store-signed binaries.
pub(super) const SIGNATURE_STORE_SIGNED_ONLY: u32 = 1 << 1;

/// Bit 2 of PROCESS_MITIGATION_BINARY_SIGNATURE_POLICY.Flags: restricts image loads to Microsoft, Store, or WHQL-signed binaries.
pub(super) const SIGNATURE_MITIGATION_OPT_IN: u32 = 1 << 2;

/// Bit 3 of PROCESS_MITIGATION_BINARY_SIGNATURE_POLICY.Flags: audits non-Microsoft-signed image loads without blocking.
pub(super) const SIGNATURE_AUDIT_MICROSOFT_SIGNED_ONLY: u32 = 1 << 3;

/// Bit 4 of PROCESS_MITIGATION_BINARY_SIGNATURE_POLICY.Flags: audits non-Store-signed image loads without blocking.
pub(super) const SIGNATURE_AUDIT_STORE_SIGNED_ONLY: u32 = 1 << 4;

/// Bit 0 of PROCESS_MITIGATION_EXTENSION_POINT_DISABLE_POLICY.Flags: blocks legacy AppInit_DLLs, global SetWindowsHookEx, and Winsock LSP injection.
pub(super) const EXTENSION_POINT_DISABLE: u32 = 1 << 0;
