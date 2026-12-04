use crate::process_pe_tests::{ProcessOptionalHeader, ProcessPeAddress, query_process_image_optional_header, query_process_pe_address_from_peb};
use crate::process_pe_tests::sections::{ProcessSection, query_process_sections};
use crate::process_telemetry_tests::{ProcessData, collect_process_data};
use std::io;
use std::os::windows::io::BorrowedHandle;

#[path = "config.rs"]
pub mod config;

#[path = "consts.rs"]
pub mod consts;

#[path = "helpers.rs"]
pub mod helpers;

#[path = "IAT/data.rs"]
pub mod iat;

pub use helpers::{MemoryRegion, query_memory_regions};
#[allow(unused_imports, reason = "ScanScratch is exported for reusable multi-region scans and is not yet wired into callers.")]
pub use helpers::ScanScratch;
use helpers::memory_error;


/// Shared owned Generic metadata, main-image layout, and read bounds for memory consumers such as IAT processing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemoryData
{
    pub process: ProcessData,
    pub image: ProcessPeAddress,
    pub header: ProcessOptionalHeader,
    pub sections: Vec<ProcessSection>,
    pub regions: Vec<MemoryRegion>,
    pub scan_size: usize,
}


/// Collects shared metadata with query/read access; scan_size bounds later image reads (None uses SizeOfImage), and print_errors controls diagnostics. Returns owned data or the first error.
pub fn collect_memory_data(handle: BorrowedHandle<'_>, scan_size: Option<usize>, print_errors: bool) -> io::Result<MemoryData>
{
    if scan_size == Some(0)
    {
        return Err(memory_error(io::ErrorKind::InvalidInput, "Supply a nonzero memory scan size.", print_errors));
    }

    let process = collect_process_data(handle, print_errors)?;
    let image = query_process_pe_address_from_peb(handle, process.process.peb_base_address, print_errors)?;
    let header = query_process_image_optional_header(handle, image.image_base_address, print_errors)?;
    let scan_size = scan_size.unwrap_or(header.size_of_image as usize);

    if scan_size > header.size_of_image as usize
    {
        return Err(memory_error(io::ErrorKind::InvalidInput, "The requested scan size exceeds the main image's SizeOfImage.", print_errors));
    }

    let sections = query_process_sections(handle, image.image_base_address, print_errors)?;
    let regions = query_memory_regions(handle, print_errors)?;
    
    Ok(MemoryData
    {
        process,
        image,
        header,
        sections,
        regions,
        scan_size,
    })
}