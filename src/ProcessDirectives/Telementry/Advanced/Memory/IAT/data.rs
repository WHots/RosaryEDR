use super::MemoryData;
use super::helpers::{MemoryReader, memory_error};
use crate::process_pe_tests::read_process_bytes;
use std::io;
use std::os::windows::io::BorrowedHandle;

#[path = "helpers.rs"]
mod helpers;

#[path = "imports_diag.rs"]
mod imports_diag;

use helpers::MAX_IMPORT_NAME;
use imports_diag::scan_import_tables;

/// Owned location of an IAT slot; target_va is its sampled pointer value, and file_offset is absent without unambiguous file backing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportLocation
{
    pub va: usize,
    pub rva: u32,
    pub file_offset: Option<u64>,
    pub target_va: usize,
    pub delay_loaded: bool,
}


/// Matching slots grouped by case-insensitive DLL identity and exact API name; count equals locations.len().
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportApiHits
{
    pub dll_name: String,
    pub api_name: String,
    pub count: usize,
    pub locations: Vec<ImportLocation>,
}


/// Import whose API name cannot be established: Some ordinal means ordinal-only, and None means a missing lookup table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnresolvedImport
{
    pub dll_name: String,
    pub ordinal: Option<u16>,
    pub location: ImportLocation,
}


/// Owned ordinary/delay-import scan; successful traversal can still have incomplete name coverage, explicitly listed in unresolved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportScanResult
{
    pub imports: Vec<ImportApiHits>,
    pub total_hits: usize,
    pub entries_scanned: usize,
    pub unresolved: Vec<UnresolvedImport>,
    pub name_coverage_complete: bool,
}


/// Scans selected case-sensitive API names using collected memory bounds/layout and a read-capable handle to the same process; print_errors controls diagnostics. Returns owned import results or the first error.
pub fn collect_import_data(handle: BorrowedHandle<'_>, data: &MemoryData, api_names: &[&str], print_errors: bool) -> io::Result<ImportScanResult>
{
    if api_names.is_empty() || api_names.len() > 4096 || api_names.iter().any(|name| name.is_empty() || name.len() >= MAX_IMPORT_NAME || !name.is_ascii() || name.as_bytes().contains(&0))
    {
        return Err(memory_error(io::ErrorKind::InvalidInput, "Supply 1-4096 nonempty ASCII API names without NULs (each shorter than 4096 bytes).", print_errors));
    }

    let mut memory = MemoryReader
    {
        image_base_address: data.image.image_base_address,
        scan_size: data.scan_size,
        print_errors,
        read_memory: |address, bytes: &mut [u8]| read_process_bytes(handle, address, bytes, "NtReadVirtualMemory(IAT scan)", false),
    };

    scan_import_tables(&mut memory, &data.header, &data.sections, api_names)
}
