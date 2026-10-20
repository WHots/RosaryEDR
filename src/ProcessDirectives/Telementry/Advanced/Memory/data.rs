use crate::process_pe_tests::{query_process_image_optional_header, query_process_pe_address, read_process_bytes};
use crate::process_pe_tests::sections::query_process_sections;
use crate::process_telemetry_tests::collect_process_data;
use std::io;
use std::os::windows::io::BorrowedHandle;

pub mod helpers;
pub mod imports_diag;

use helpers::{MemoryReader, scan_error};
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


/// Owned main-image scan metadata and matches, retained independently of the temporary Generic record and borrowed process handle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemoryData
{
    pub process_id: usize,
    pub image_base_address: usize,
    pub image_size: u32,
    pub scan_size: usize,
    pub is_wow64: bool,
    pub scan: ImportScanResult,
}


/// Collects Generic metadata and scans selected case-sensitive API names; scan_size bounds the image prefix (None uses SizeOfImage), and print_errors controls diagnostics. Requires query/read access and returns owned results or the first error.
pub fn collect_memory_data(handle: BorrowedHandle<'_>, api_names: &[&str], scan_size: Option<usize>, print_errors: bool) -> io::Result<MemoryData>
{
    if api_names.is_empty() || api_names.len() > 4096 || api_names.iter().any(|name| name.is_empty() || name.len() >= helpers::MAX_IMPORT_NAME || !name.is_ascii() || name.as_bytes().contains(&0)) || scan_size == Some(0)
    {
        return Err(scan_error(io::ErrorKind::InvalidInput, "Supply 1-4096 nonempty ASCII API names without NULs (each shorter than 4096 bytes), and a nonzero scan size.", print_errors));
    }

    let process = collect_process_data(handle, print_errors)?;
    let image = query_process_pe_address(handle, print_errors)?;
    let header = query_process_image_optional_header(handle, image.image_base_address, print_errors)?;
    let scan_size = scan_size.unwrap_or(header.size_of_image as usize);

    if scan_size > header.size_of_image as usize
    {
        return Err(scan_error(io::ErrorKind::InvalidInput, "The requested scan size exceeds the main image's SizeOfImage.", print_errors));
    }

    let sections = query_process_sections(handle, image.image_base_address, print_errors)?;
    let mut memory = MemoryReader
    {
        image_base_address: image.image_base_address,
        scan_size,
        print_errors,
        read_memory: |address, bytes: &mut [u8]| read_process_bytes(handle, address, bytes, "NtReadVirtualMemory(IAT scan)", false),
    };

    let scan = scan_import_tables(&mut memory, &header, &sections, api_names)?;

    Ok(MemoryData
    {
        process_id: process.process.process_id,
        image_base_address: image.image_base_address,
        image_size: header.size_of_image,
        scan_size,
        is_wow64: image.is_wow64,
        scan,
    })
}
