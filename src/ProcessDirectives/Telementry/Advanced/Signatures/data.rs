use crate::process_memory_tests::MemoryRegion;
use crate::process_memory_tests::helpers::read_process_bytes;
use std::io;
use std::os::windows::io::BorrowedHandle;

#[path = "consts.rs"]
pub mod consts;

#[path = "helpers.rs"]
pub mod helpers;

pub use helpers::SignatureSet;

use helpers::scan_region_signatures;

/// Owned first-match outcome for one signature; absent offsets/addresses accompany found = false.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignatureResult
{
    pub name: String,
    pub found: bool,
    pub region_offset: Option<usize>,
    pub address: Option<usize>,
}


/// Owned caller-selected memory-region metadata, starting offset, and per-pattern outcomes; bytes_read counts actual transferred bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignatureData
{
    pub region: MemoryRegion,
    pub scan_start_offset: usize,
    pub bytes_read: usize,
    pub signatures: Vec<SignatureResult>,
}


/// Scans a selected region from start_offset with a reusable compiled pattern list; Memory owns reads, and print_errors controls diagnostics.
pub fn collect_signature_data(handle: BorrowedHandle<'_>, region: &MemoryRegion, start_offset: usize, signatures: &SignatureSet, print_errors: bool) -> io::Result<SignatureData>
{
    scan_region_signatures(region, start_offset, signatures, |address, bytes| read_process_bytes(handle, address, bytes, "NtReadVirtualMemory(region signatures)", false), print_errors)
}
