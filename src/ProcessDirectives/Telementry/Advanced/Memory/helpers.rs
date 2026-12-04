use super::config::{MEM_IMAGE_EXECUTABLE_ONLY, MEM_MAPPED_EXECUTABLE_ONLY, MEM_PRIVATE_EXECUTABLE_ONLY, SCAN_MEM_IMAGE, SCAN_MEM_MAPPED, SCAN_MEM_PRIVATE};
use super::consts::{MAX_READ_BUFFER_SIZE, MAX_READ_OVERLAP_SIZE, READ_CHUNK_SIZE};
use crate::error_handle;
use crate::process_imports::process_apis;
use crate::process_pe_tests::ProcessOptionalHeader;
use std::ffi::c_void;
use std::fmt;
use std::io;
use std::mem::size_of;
use std::os::windows::io::{AsRawHandle, BorrowedHandle};
use std::ptr;
use std::sync::atomic::{Ordering, compiler_fence};
use windows_sys::Win32::Foundation::{GetLastError, ERROR_INVALID_PARAMETER};
use windows_sys::Win32::System::Memory::{MEMORY_BASIC_INFORMATION, MEM_COMMIT, MEM_IMAGE, MEM_MAPPED, MEM_PRIVATE, PAGE_EXECUTE, PAGE_EXECUTE_READ, PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY, PAGE_GUARD, PAGE_NOACCESS, PAGE_NOCACHE, PAGE_READONLY, PAGE_READWRITE, PAGE_WRITECOMBINE, PAGE_WRITECOPY, VirtualQueryEx};

/// Page protection modifier flags always excluded from region collection and reads.
const EXCLUDED_PROTECTION_MODIFIERS: u32 = PAGE_GUARD | PAGE_NOCACHE | PAGE_WRITECOMBINE;

/// Owned committed memory-region metadata; excludes uncommitted pages, PAGE_NOACCESS, PAGE_GUARD, PAGE_NOCACHE, and PAGE_WRITECOMBINE from readable/writable/executable flags, and treats x64 PAGE_EXECUTE as readable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemoryRegion
{
    pub address: usize,
    pub allocation_base: Option<usize>,
    pub size: usize,
    pub state: u32,
    pub protection: u32,
    pub memory_type: u32,
    pub readable: bool,
    pub writable: bool,
    pub executable: bool,
    pub guarded: bool,
}


/// Classifies one OS memory-map record and clears fields for uncommitted ranges; x64 PAGE_EXECUTE is readable, while PAGE_NOACCESS, PAGE_GUARD, PAGE_NOCACHE, and PAGE_WRITECOMBINE are excluded.
impl From<&MEMORY_BASIC_INFORMATION> for MemoryRegion
{
    fn from(information: &MEMORY_BASIC_INFORMATION) -> Self
    {
        let committed = information.State == MEM_COMMIT;
        let protection = if committed
        {
            information.Protect
        }
        else
        {
            0
        };
        let base_protection = protection & 0xFF;
        let excluded_modifier = protection & EXCLUDED_PROTECTION_MODIFIERS != 0;
        let guarded = protection & PAGE_GUARD != 0;

        Self
        {
            address: information.BaseAddress as usize,
            allocation_base: (committed && !information.AllocationBase.is_null()).then_some(information.AllocationBase as usize),
            size: information.RegionSize,
            state: information.State,
            protection,
            memory_type: if committed
            {
                information.Type
            }
            else
            {
                0
            },
            readable: committed && !excluded_modifier && base_protection != PAGE_NOACCESS && matches!(base_protection, PAGE_READONLY | PAGE_READWRITE | PAGE_WRITECOPY | PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY),
            writable: committed && !excluded_modifier && matches!(base_protection, PAGE_READWRITE | PAGE_WRITECOPY | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY),
            executable: committed && !excluded_modifier && matches!(base_protection, PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY),
            guarded,
        }
    }
}


/// Reusable bounded read scratch buffer that volatile-wipes remote process bytes on wipe, release, growth, or drop.
pub struct ScanScratch
{
    buffer: Vec<u8>,
}


/// Redacts raw target memory contents while keeping buffer size diagnostics visible.
impl fmt::Debug for ScanScratch
{
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result
    {
        formatter.debug_struct("ScanScratch").field("len", &self.buffer.len()).field("capacity", &self.buffer.capacity()).finish()
    }
}


/// Creates an empty scratch buffer without allocating until a region scan runs.
impl Default for ScanScratch
{
    fn default() -> Self
    {
        Self::new()
    }
}


/// Volatile-wipes buffered remote process bytes before the backing allocation is freed.
impl Drop for ScanScratch
{
    fn drop(&mut self)
    {
        self.wipe();
    }
}


/// Manages one bounded streaming read buffer across regions and processes with volatile cleanup.
impl ScanScratch
{
    /// Constructs an empty scratch buffer with zero allocated capacity.
    pub const fn new() -> Self
    {
        Self
        {
            buffer: Vec::new(),
        }
    }


    /// Returns the currently allocated byte capacity of the reusable read buffer.
    pub fn capacity(&self) -> usize
    {
        self.buffer.capacity()
    }


    /// Volatile-zeros all initialized bytes in place while keeping the allocated capacity for reuse.
    pub fn wipe(&mut self)
    {
        wipe_bytes(&mut self.buffer);
    }


    /// Volatile-zeros buffered remote bytes and frees the backing allocation when finishing a process or parking a worker.
    pub fn release(&mut self)
    {
        self.wipe();
        self.buffer = Vec::new();
    }


    /// Streams a readable region suffix using this reusable buffer and consts.rs limits; visit receives region-relative offsets and returns false to stop.
    pub fn read_region_chunks(&mut self, region: &MemoryRegion, start_offset: usize, overlap_size: usize, mut read_memory: impl FnMut(usize, &mut [u8]) -> io::Result<()>, mut visit: impl FnMut(usize, &[u8]) -> bool, print_errors: bool) -> io::Result<usize>
    {
        if region.address == 0 || region.address.checked_add(region.size).is_none() || start_offset > region.size || overlap_size > MAX_READ_OVERLAP_SIZE
        {
            return Err(memory_error(io::ErrorKind::InvalidInput, "The region has an invalid address/offset or overlap exceeds MAX_READ_OVERLAP_SIZE.", print_errors));
        }

        if region.state != MEM_COMMIT || !region.readable || region.guarded || region.protection & EXCLUDED_PROTECTION_MODIFIERS != 0 || region.protection & 0xFF == PAGE_NOACCESS
        {
            return Err(memory_error(io::ErrorKind::PermissionDenied, "The selected region is not committed, readable, and free of excluded page flags.", print_errors));
        }

        let scan_size = region.size - start_offset;

        if scan_size == 0
        {
            return Ok(0);
        }

        let capacity = READ_CHUNK_SIZE.min(scan_size).checked_add(overlap_size).filter(|&size| size <= MAX_READ_BUFFER_SIZE).ok_or_else(|| memory_error(io::ErrorKind::InvalidInput, "The requested read buffer overflows or exceeds MAX_READ_BUFFER_SIZE.", print_errors))?;
        let buffer = self.prepare_buffer(capacity, print_errors)?;

        let mut bytes_read = 0;
        let mut overlap = 0;

        while bytes_read < scan_size
        {
            let length = READ_CHUNK_SIZE.min(scan_size - bytes_read);

            if let Err(error) = read_memory(region.address + start_offset + bytes_read, &mut buffer[overlap..overlap + length])
            {
                let _ = error_handle::handle_std_error(&error, "Reading process memory region", print_errors);
                return Err(error);
            }

            let window_offset = start_offset + bytes_read - overlap;
            let window_length = overlap + length;
            bytes_read += length;

            if !visit(window_offset, &buffer[..window_length])
            {
                break;
            }

            overlap = overlap_size.min(window_length);
            buffer.copy_within(window_length - overlap..window_length, 0);
        }

        Ok(bytes_read)
    }


    /// Ensures the backing buffer holds at least required initialized bytes; wipes and releases before growing so old remote bytes never remain in a reallocated block.
    fn prepare_buffer(&mut self, required: usize, print_errors: bool) -> io::Result<&mut [u8]>
    {
        if required > self.buffer.capacity()
        {
            self.release();
            self.buffer.try_reserve_exact(required).map_err(|_| memory_error(io::ErrorKind::OutOfMemory, "Could not allocate the memory-region read buffer.", print_errors))?;
        }

        if self.buffer.len() < required
        {
            self.buffer.resize(required, 0);
        }

        Ok(&mut self.buffer[..required])
    }
}


/// Bounded image reader; the callback must fill the entire supplied buffer or return an error.
pub(super) struct MemoryReader<F>
{
    pub image_base_address: usize,
    pub scan_size: usize,
    pub print_errors: bool,
    pub read_memory: F,
}


/// Shared range checks for native reads and deterministic memory-consumer fixtures.
impl<F: FnMut(usize, &mut [u8]) -> io::Result<()>> MemoryReader<F>
{
    /// Reads bytes at an image-relative offset only if the entire range fits the configured image prefix.
    pub fn read(&mut self, rva: usize, bytes: &mut [u8]) -> io::Result<()>
    {
        if rva.checked_add(bytes.len()).is_none_or(|end| end > self.scan_size) || self.image_base_address.checked_add(self.scan_size).is_none()
        {
            return Err(memory_error(io::ErrorKind::InvalidData, "A memory read exceeds the scan range or overflows the address space.", self.print_errors));
        }

        if let Err(error) = (self.read_memory)(self.image_base_address + rva, bytes)
        {
            let _ = error_handle::handle_std_error(&error, "Reading process memory", self.print_errors);
            return Err(error);
        }

        Ok(())
    }
}


/// Collects committed regions matching config.rs toggles (MEM_PRIVATE, MEM_MAPPED, MEM_IMAGE) while excluding MEM_FREE, MEM_RESERVE, PAGE_NOACCESS, PAGE_GUARD, PAGE_NOCACHE, and PAGE_WRITECOMBINE; requires PROCESS_QUERY_INFORMATION and reads no contents.
/// SAFETY: The borrowed handle remains live; VirtualQueryEx writes one initialized, size-matched local structure. Queried remote addresses are numeric input only and never dereferenced locally.
pub fn query_memory_regions(handle: BorrowedHandle<'_>, print_errors: bool) -> io::Result<Vec<MemoryRegion>>
{
    let mut regions = Vec::new();
    let mut address = 0_usize;

    loop
    {
        let mut information = MEMORY_BASIC_INFORMATION::default();
        let returned = unsafe
        {
            VirtualQueryEx(handle.as_raw_handle(), address as *const c_void, &mut information, size_of::<MEMORY_BASIC_INFORMATION>())
        };

        if returned == 0
        {
            let code = unsafe
            {
                GetLastError()
            };

            if code == ERROR_INVALID_PARAMETER && address != 0
            {
                break;
            }

            return Err(error_handle::handle_win32_error(code, "VirtualQueryEx(memory regions)", print_errors));
        }

        if returned != size_of::<MEMORY_BASIC_INFORMATION>()
        {
            return Err(memory_error(io::ErrorKind::UnexpectedEof, "VirtualQueryEx returned an incomplete memory-region record.", print_errors));
        }

        let base = information.BaseAddress as usize;
        let end = base.checked_add(information.RegionSize).ok_or_else(|| memory_error(io::ErrorKind::InvalidData, "A queried memory region overflows its address range.", print_errors))?;

        if base != address || end <= address
        {
            return Err(memory_error(io::ErrorKind::Interrupted, "The process memory map changed or returned a nonadvancing region; retry collection.", print_errors));
        }

        let region = MemoryRegion::from(&information);

        if region_matches_filter(&region, SCAN_MEM_PRIVATE, MEM_PRIVATE_EXECUTABLE_ONLY, SCAN_MEM_MAPPED, MEM_MAPPED_EXECUTABLE_ONLY, SCAN_MEM_IMAGE, MEM_IMAGE_EXECUTABLE_ONLY)
        {
            regions.try_reserve(1).map_err(|_| memory_error(io::ErrorKind::OutOfMemory, "Could not allocate memory-region metadata.", print_errors))?;
            regions.push(region);
        }

        address = end;
    }

    Ok(regions)
}


/// Finds the readable executable region containing the main image's declared entry point using collected metadata, returning the region and its starting offset without new memory queries.
pub fn entry_point_region(image_base_address: usize, header: &ProcessOptionalHeader, regions: &[MemoryRegion], print_errors: bool) -> io::Result<(MemoryRegion, usize)>
{
    if image_base_address == 0 || image_base_address.checked_add(header.size_of_image as usize).is_none() || header.entry_point_rva >= header.size_of_image
    {
        return Err(memory_error(io::ErrorKind::InvalidData, "The main image or its entry-point range is invalid.", print_errors));
    }

    if header.entry_point_rva == 0
    {
        return Err(memory_error(io::ErrorKind::NotFound, "The main image declares no PE entry point.", print_errors));
    }

    let entry_address = image_base_address + header.entry_point_rva as usize;
    let mut selected = None;

    for region in regions
    {
        let end = region.address.checked_add(region.size).ok_or_else(|| memory_error(io::ErrorKind::InvalidData, "A memory-region range overflows during entry-point lookup.", print_errors))?;

        if entry_address < region.address || entry_address >= end
        {
            continue;
        }

        if selected.is_some() || region.state != MEM_COMMIT || !region.readable || !region.executable || region.guarded || region.protection & EXCLUDED_PROTECTION_MODIFIERS != 0 || region.protection & 0xFF == PAGE_NOACCESS
        {
            return Err(memory_error(io::ErrorKind::InvalidData, "The entry point has overlapping mappings or is not in readable, executable memory free of excluded page flags.", print_errors));
        }

        selected = Some((*region, entry_address - region.address));
    }

    selected.ok_or_else(|| memory_error(io::ErrorKind::InvalidData, "The PE entry point is not contained in a collected readable executable region.", print_errors))
}


/// Streams a readable region suffix using consts.rs buffer limits; visit receives region-relative offsets and returns false to stop. Callbacks must fill the entire buffer or fail; returns actual transferred bytes and volatile-wipes its buffer before freeing on return.
pub fn read_region_chunks(region: &MemoryRegion, start_offset: usize, overlap_size: usize, read_memory: impl FnMut(usize, &mut [u8]) -> io::Result<()>, visit: impl FnMut(usize, &[u8]) -> bool, print_errors: bool) -> io::Result<usize>
{
    let mut scratch = ScanScratch::new();
    scratch.read_region_chunks(region, start_offset, overlap_size, read_memory, visit, print_errors)
}


/// Reads exactly the supplied buffer length from a remote address, checking range arithmetic and native transfer counts; reports failures according to print_errors.
/// SAFETY: The borrowed process handle remains live, the mutable slice provides a writable buffer of the requested length, and remote addresses are passed to NtReadVirtualMemory without local dereferencing.
pub(crate) fn read_process_bytes(handle: BorrowedHandle<'_>, address: usize, bytes: &mut [u8], context: &str, print_errors: bool) -> io::Result<()>
{
    if address.checked_add(bytes.len()).is_none()
    {
        let error = io::Error::new(io::ErrorKind::InvalidData, "The remote memory read overflows the address range.");
        let _ = error_handle::handle_std_error(&error, context, print_errors);

        return Err(error);
    }

    let mut bytes_read = 0;
    let apis = process_apis(print_errors)?;

    let status = unsafe
    {
        (apis.nt_read_virtual_memory)(handle.as_raw_handle(), address as *const c_void, bytes.as_mut_ptr().cast(), bytes.len(), &mut bytes_read)
    };

    if status < 0
    {
        return Err(error_handle::handle_ntstatus_error(status, context, print_errors));
    }

    if bytes_read != bytes.len()
    {
        let error = io::Error::new(io::ErrorKind::UnexpectedEof, format!("The remote memory read returned {bytes_read} bytes; expected {}.", bytes.len()));
        let _ = error_handle::handle_std_error(&error, context, print_errors);

        return Err(error);
    }

    Ok(())
}


/// Constructs and optionally reports a memory collection/processing error without discarding its I/O kind.
pub(super) fn memory_error(kind: io::ErrorKind, message: &str, print_errors: bool) -> io::Error
{
    let error = io::Error::new(kind, message);
    let _ = error_handle::handle_std_error(&error, "Collecting or processing process memory", print_errors);
    error
}


/// Evaluates hard state/protection exclusions and config.rs memory-type and executable-only toggles for one classified region.
fn region_matches_filter(region: &MemoryRegion, scan_private: bool, private_exec_only: bool, scan_mapped: bool, mapped_exec_only: bool, scan_image: bool, image_exec_only: bool) -> bool
{
    if region.state != MEM_COMMIT || !region.readable || region.guarded || region.protection & EXCLUDED_PROTECTION_MODIFIERS != 0 || region.protection & 0xFF == PAGE_NOACCESS
    {
        return false;
    }

    let (enabled, executable_only) = match region.memory_type
    {
        MEM_PRIVATE => (scan_private, private_exec_only),
        MEM_MAPPED => (scan_mapped, mapped_exec_only),
        MEM_IMAGE => (scan_image, image_exec_only),
        _ => return false,
    };

    enabled && (!executable_only || region.executable)
}


/// Overwrites every byte in bytes with zero using aligned word/byte volatile stores and a compiler fence so the wipe cannot be eliminated.
/// SAFETY: Every element of bytes is initialized and uniquely borrowed, usize accepts all bit patterns without padding, and align_to_mut yields disjoint valid aligned slices covering bytes.
fn wipe_bytes(bytes: &mut [u8])
{
    if bytes.is_empty()
    {
        return;
    }

    let (prefix, words, suffix) = unsafe
    {
        bytes.align_to_mut::<usize>()
    };

    for byte in prefix
    {
        unsafe
        {
            ptr::write_volatile(byte, 0);
        }
    }

    for word in words
    {
        unsafe
        {
            ptr::write_volatile(word, 0);
        }
    }

    for byte in suffix
    {
        unsafe
        {
            ptr::write_volatile(byte, 0);
        }
    }

    compiler_fence(Ordering::SeqCst);
}