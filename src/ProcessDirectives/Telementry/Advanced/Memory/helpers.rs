use super::consts::{MAX_READ_BUFFER_SIZE, MAX_READ_OVERLAP_SIZE, READ_CHUNK_SIZE};
use crate::error_handle;
use crate::process_imports::process_apis;
use crate::process_pe_tests::ProcessOptionalHeader;
use std::ffi::c_void;
use std::io;
use std::mem::size_of;
use std::os::windows::io::{AsRawHandle, BorrowedHandle};
use windows_sys::Win32::Foundation::{GetLastError, ERROR_INVALID_PARAMETER};
use windows_sys::Win32::System::Memory::{MEMORY_BASIC_INFORMATION, MEM_COMMIT, MEM_FREE, PAGE_EXECUTE, PAGE_EXECUTE_READ, PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY, PAGE_GUARD, PAGE_READONLY, PAGE_READWRITE, PAGE_WRITECOPY, VirtualQueryEx};

/// Owned memory-map metadata; readable/writable exclude guarded or uncommitted pages, while executable records committed execution permission even when guarded.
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


/// Classifies one OS memory-map record and clears fields that Windows leaves undefined for free/reserved ranges.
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
        let guarded = protection & PAGE_GUARD != 0;

        Self
        {
            address: information.BaseAddress as usize,
            allocation_base: (information.State != MEM_FREE && !information.AllocationBase.is_null()).then_some(information.AllocationBase as usize),
            size: information.RegionSize,
            state: information.State,
            protection,
            memory_type: if information.State == MEM_FREE
            {
                0
            }
            else
            {
                information.Type
            },
            readable: committed && !guarded && matches!(base_protection, PAGE_READONLY | PAGE_READWRITE | PAGE_WRITECOPY | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY),
            writable: committed && !guarded && matches!(base_protection, PAGE_READWRITE | PAGE_WRITECOPY | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY),
            executable: committed && matches!(base_protection, PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY),
            guarded,
        }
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


/// Collects all free/reserved/committed regions and their access classifications without PE headers or names; requires PROCESS_QUERY_INFORMATION, reads no contents, and optionally reports errors without partial data.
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

        regions.try_reserve(1).map_err(|_| memory_error(io::ErrorKind::OutOfMemory, "Could not allocate memory-region metadata.", print_errors))?;
        regions.push(MemoryRegion::from(&information));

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

        if selected.is_some() || region.state != MEM_COMMIT || !region.readable || !region.executable || region.guarded || region.protection & PAGE_GUARD != 0
        {
            return Err(memory_error(io::ErrorKind::InvalidData, "The entry point has overlapping mappings or is not in readable, unguarded executable memory.", print_errors));
        }

        selected = Some((*region, entry_address - region.address));
    }

    selected.ok_or_else(|| memory_error(io::ErrorKind::InvalidData, "The PE entry point is not contained in a collected readable executable region.", print_errors))
}


/// Streams a readable region suffix using consts.rs buffer limits; visit receives region-relative offsets and returns false to stop. Callbacks must fill the entire buffer or fail; returns actual transferred bytes and frees its buffer on return.
pub fn read_region_chunks(region: &MemoryRegion, start_offset: usize, overlap_size: usize, mut read_memory: impl FnMut(usize, &mut [u8]) -> io::Result<()>, mut visit: impl FnMut(usize, &[u8]) -> bool, print_errors: bool) -> io::Result<usize>
{
    if region.address == 0 || region.address.checked_add(region.size).is_none() || start_offset > region.size || overlap_size > MAX_READ_OVERLAP_SIZE
    {
        return Err(memory_error(io::ErrorKind::InvalidInput, "The region has an invalid address/offset or overlap exceeds MAX_READ_OVERLAP_SIZE.", print_errors));
    }

    if region.state != MEM_COMMIT || !region.readable || region.guarded || region.protection & PAGE_GUARD != 0
    {
        return Err(memory_error(io::ErrorKind::PermissionDenied, "The selected region is not committed, readable, and unguarded.", print_errors));
    }

    let scan_size = region.size - start_offset;

    if scan_size == 0
    {
        return Ok(0);
    }

    let capacity = READ_CHUNK_SIZE.min(scan_size).checked_add(overlap_size).filter(|&size| size <= MAX_READ_BUFFER_SIZE).ok_or_else(|| memory_error(io::ErrorKind::InvalidInput, "The requested read buffer overflows or exceeds MAX_READ_BUFFER_SIZE.", print_errors))?;
    let mut buffer = Vec::new();
    buffer.try_reserve_exact(capacity).map_err(|_| memory_error(io::ErrorKind::OutOfMemory, "Could not allocate the memory-region read buffer.", print_errors))?;
    buffer.resize(capacity, 0);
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