/// ImageBaseAddress field offsets in the native x64 and WoW64 x86 PEB layouts.
pub(super) const PEB64_IMAGE_BASE_OFFSET: usize = 0x10;
pub(super) const PEB32_IMAGE_BASE_OFFSET: usize = 0x08;

/// Windows loader section-count limit, shared by COFF validation and bounded section-table reads.
pub(super) const MAX_IMAGE_SECTIONS: usize = 96;

/// DOS header marker MZ (0x5A4D); check at the image base when validating a PE.
pub const MZ_SIGNATURE: [u8; 2] = [0x4D, 0x5A];

/// NT header marker PE\0\0 (0x00004550); check at the DOS header's e_lfanew offset.
pub const PE_SIGNATURE: [u8; 4] = [0x50, 0x45, 0x00, 0x00];

/// Single-byte x64 NOP instruction; useful for recognizing instruction padding.
pub const X64_NOP: [u8; 1] = [0x90];

/// Single-byte x64 near RET instruction; useful for locating possible function returns.
pub const X64_RET: [u8; 1] = [0xC3];

/// Single-byte x64 INT3 instruction; useful for recognizing breakpoint bytes or padding.
pub const X64_INT3: [u8; 1] = [0xCC];
