#[path = "consts.rs"]
pub mod consts;

#[path = "helpers.rs"]
pub mod helpers;

#[path = "sections.rs"]
pub mod sections;

#[path = "signatures.rs"]
pub mod signatures;

pub(crate) use crate::process_memory_tests::helpers::read_process_bytes;
pub use helpers::{query_process_image_optional_header, query_process_pe_address_from_peb, validate_process_pe_image};
#[allow(unused_imports, reason = "The standalone image-address and COFF queries are exposed for inspection callers.")]
pub use helpers::{query_process_image_file_header, query_process_pe_address};


/// Numeric target addresses for the selected PEB and its reported main executable image, with the target's WoW64 state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProcessPeAddress
{
    pub peb_base_address: usize,
    pub image_base_address: usize,
    pub is_wow64: bool,
}


/// Owned common optional-header fields for a PE32 or PE32+ image; these values describe the image layout and are not a native API buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProcessOptionalHeader
{
    pub magic: u16,
    pub entry_point_rva: u32,
    pub size_of_image: u32,
    pub size_of_headers: u32,
    pub section_alignment: u32,
}
