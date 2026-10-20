use crate::error_handle;
pub(crate) use crate::process_memory_tests::helpers::read_process_bytes;
use crate::process_telemetry_tests::helpers::query_process_basic_information;
use signatures::{contains_signature, MZ_SIGNATURE, PE_SIGNATURE};
use std::io;
use std::mem::{offset_of, size_of};
use std::os::windows::io::{AsRawHandle, BorrowedHandle};
use windows_sys::Wdk::System::Threading::{NtQueryInformationProcess, ProcessWow64Information};
use windows_sys::Win32::System::Diagnostics::Debug::{IMAGE_FILE_EXECUTABLE_IMAGE, IMAGE_FILE_HEADER, IMAGE_NT_OPTIONAL_HDR32_MAGIC, IMAGE_NT_OPTIONAL_HDR64_MAGIC, IMAGE_OPTIONAL_HEADER32, IMAGE_OPTIONAL_HEADER64};
use windows_sys::Win32::System::SystemInformation::{IMAGE_FILE_MACHINE_AMD64, IMAGE_FILE_MACHINE_I386};

#[path = "signatures.rs"]
#[allow(dead_code, reason = "The signature catalog includes opcode entries available for future inspection callers.")]
pub mod signatures;

#[path = "sections.rs"]
pub mod sections;

/// ImageBaseAddress field offsets in the native x64 and WoW64 x86 PEB layouts.
const PEB64_IMAGE_BASE_OFFSET: usize = 0x10;
const PEB32_IMAGE_BASE_OFFSET: usize = 0x08;

/// Windows loader section-count limit, shared by COFF validation and bounded section-table reads.
const MAX_IMAGE_SECTIONS: usize = 96;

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


/// Queries a borrowed process's native PEB, selects its native/WoW64 image, and verifies MZ/PE signatures; returns owned addresses and optionally reports failures.
pub fn query_process_pe_address(handle: BorrowedHandle<'_>, print_errors: bool) -> io::Result<ProcessPeAddress>
{
    let process = query_process_basic_information(handle, print_errors)?;
    query_process_pe_address_from_peb(handle, process.PebBaseAddress as usize, print_errors)
}


/// Reuses a native PEB address from the same process's Generic metadata, selecting PEB32 for WoW64 targets; returns checked main-image addresses and optionally reports failures.
/// SAFETY: The initialized pointer-sized WoW64 result remains writable during the native call; supplied and queried PEB addresses are passed to bounded remote reads and never dereferenced locally.
pub fn query_process_pe_address_from_peb(handle: BorrowedHandle<'_>, native_peb_base_address: usize, print_errors: bool) -> io::Result<ProcessPeAddress>
{
    let mut wow64_peb = 0_usize;
    let mut returned_length = 0;
    let size = size_of::<usize>() as u32;

    let status = unsafe
    {
        NtQueryInformationProcess(handle.as_raw_handle(), ProcessWow64Information, (&mut wow64_peb as *mut usize).cast(), size, &mut returned_length)
    };

    if status < 0
    {
        return Err(error_handle::handle_ntstatus_error(status, "NtQueryInformationProcess(ProcessWow64Information)", print_errors));
    }

    if returned_length != size
    {
        let error = io::Error::new(io::ErrorKind::InvalidData, format!("WoW64 information returned {returned_length} bytes; expected {size}."));
        let _ = error_handle::handle_std_error(&error, "Querying process PE address", print_errors);
        return Err(error);
    }

    let is_wow64 = wow64_peb != 0;
    let peb_base_address = if is_wow64
    {
        if wow64_peb > u32::MAX as usize
        {
            let error = io::Error::new(io::ErrorKind::InvalidData, "The WoW64 PEB address exceeds the 32-bit address range.");
            let _ = error_handle::handle_std_error(&error, "Querying process PE address", print_errors);
            return Err(error);
        }

        wow64_peb
    }
    else
    {
        native_peb_base_address
    };

    if peb_base_address == 0
    {
        let error = io::Error::new(io::ErrorKind::InvalidData, "The process query returned a null PEB address.");
        let _ = error_handle::handle_std_error(&error, "Querying process PE address", print_errors);
        
        return Err(error);
    }

    let image_base_address = read_image_base_address(handle, peb_base_address, is_wow64, print_errors)?;

    validate_process_pe_image(handle, image_base_address, print_errors)?;

    Ok(ProcessPeAddress
    {
        peb_base_address,
        image_base_address,
        is_wow64,
    })
}


/// Checks MZ and PE\0\0 at a borrowed process's image base and signed e_lfanew offset; returns the remote NT signature address or an optionally reported error, without validating later headers.
pub fn validate_process_pe_image(handle: BorrowedHandle<'_>, image_base_address: usize, print_errors: bool) -> io::Result<usize>
{
    if image_base_address == 0
    {
        let error = io::Error::new(io::ErrorKind::InvalidData, "The image base address is null.");
        let _ = error_handle::handle_std_error(&error, "Validating process PE image", print_errors);

        return Err(error);
    }

    let mut dos_header = [0_u8; 64];

    read_process_bytes(handle, image_base_address, &mut dos_header, "NtReadVirtualMemory(DOS header)", print_errors)?;

    if !contains_signature(&dos_header[..MZ_SIGNATURE.len()], &MZ_SIGNATURE)
    {
        let error = io::Error::new(io::ErrorKind::InvalidData, "The image base does not contain the MZ signature.");
        let _ = error_handle::handle_std_error(&error, "Validating process PE image", print_errors);

        return Err(error);
    }

    let nt_offset = i32::from_le_bytes([dos_header[0x3C], dos_header[0x3D], dos_header[0x3E], dos_header[0x3F]]);

    if nt_offset < dos_header.len() as i32
    {
        let error = io::Error::new(io::ErrorKind::InvalidData, format!("The e_lfanew offset {nt_offset} is negative or overlaps the DOS header."));
        let _ = error_handle::handle_std_error(&error, "Validating process PE image", print_errors);

        return Err(error);
    }

    let Some(nt_headers_address) = image_base_address.checked_add(nt_offset as usize) else
    {
        let error = io::Error::new(io::ErrorKind::InvalidData, "The NT header address overflows the address range.");
        let _ = error_handle::handle_std_error(&error, "Validating process PE image", print_errors);

        return Err(error);
    };

    let mut signature = [0_u8; PE_SIGNATURE.len()];
    read_process_bytes(handle, nt_headers_address, &mut signature, "NtReadVirtualMemory(PE signature)", print_errors)?;

    if !contains_signature(&signature, &PE_SIGNATURE)
    {
        let error = io::Error::new(io::ErrorKind::InvalidData, "The e_lfanew address does not contain the PE signature.");
        let _ = error_handle::handle_std_error(&error, "Validating process PE image", print_errors);
        return Err(error);
    }

    Ok(nt_headers_address)
}


/// Verifies a borrowed process's image signatures and returns its owned x86/x64 COFF file header after basic field checks; print_errors controls reporting, and optional headers/sections remain unparsed.
pub fn query_process_image_file_header(handle: BorrowedHandle<'_>, image_base_address: usize, print_errors: bool) -> io::Result<IMAGE_FILE_HEADER>
{
    let nt_headers_address = validate_process_pe_image(handle, image_base_address, print_errors)?;
    read_image_file_header(handle, nt_headers_address, print_errors)
}


/// Returns common optional-header fields including the declared entry RVA after checking length, machine/magic pairing, sizes, alignment, and address bounds; print_errors controls failure reporting.
pub fn query_process_image_optional_header(handle: BorrowedHandle<'_>, image_base_address: usize, print_errors: bool) -> io::Result<ProcessOptionalHeader>
{
    let nt_headers_address = validate_process_pe_image(handle, image_base_address, print_errors)?;
    let file_header = read_image_file_header(handle, nt_headers_address, print_errors)?;
    read_image_optional_header(handle, image_base_address, nt_headers_address, &file_header, print_errors)
}


/// Reads the optional-header prefix using an already validated COFF header and NT signature address; returns checked common layout fields and optionally reports failures.
fn read_image_optional_header(handle: BorrowedHandle<'_>, image_base_address: usize, nt_headers_address: usize, file_header: &IMAGE_FILE_HEADER, print_errors: bool) -> io::Result<ProcessOptionalHeader>
{

    let Some(optional_header_address) = nt_headers_address.checked_add(PE_SIGNATURE.len() + size_of::<IMAGE_FILE_HEADER>()) else
    {
        let error = io::Error::new(io::ErrorKind::InvalidData, "The optional header address overflows the address range.");
        let _ = error_handle::handle_std_error(&error, "Querying process optional header", print_errors);

        return Err(error);
    };

    let Some(declared_end_address) = optional_header_address.checked_add(file_header.SizeOfOptionalHeader as usize) else
    {
        let error = io::Error::new(io::ErrorKind::InvalidData, "The declared optional header range overflows the address range.");
        let _ = error_handle::handle_std_error(&error, "Querying process optional header", print_errors);

        return Err(error);
    };

    let mut bytes = [0_u8; offset_of!(IMAGE_OPTIONAL_HEADER64, SizeOfHeaders) + size_of::<u32>()];
    read_process_bytes(handle, optional_header_address, &mut bytes, "NtReadVirtualMemory(optional header prefix)", print_errors)?;
    let magic = u16::from_le_bytes([bytes[0], bytes[1]]);
    let expected_magic = if file_header.Machine == IMAGE_FILE_MACHINE_I386
    {
        IMAGE_NT_OPTIONAL_HDR32_MAGIC
    }
    else
    {
        IMAGE_NT_OPTIONAL_HDR64_MAGIC
    };

    if magic != expected_magic
    {
        let error = io::Error::new(io::ErrorKind::InvalidData, format!("Optional-header magic 0x{magic:04X} does not match machine 0x{:04X}; expected 0x{expected_magic:04X}.", file_header.Machine));
        let _ = error_handle::handle_std_error(&error, "Querying process optional header", print_errors);

        return Err(error);
    }

    let header = ProcessOptionalHeader
    {
        magic,
        entry_point_rva: u32::from_le_bytes([bytes[0x10], bytes[0x11], bytes[0x12], bytes[0x13]]),
        size_of_image: u32::from_le_bytes([bytes[0x38], bytes[0x39], bytes[0x3A], bytes[0x3B]]),
        size_of_headers: u32::from_le_bytes([bytes[0x3C], bytes[0x3D], bytes[0x3E], bytes[0x3F]]),
        section_alignment: u32::from_le_bytes([bytes[0x20], bytes[0x21], bytes[0x22], bytes[0x23]]),
    };

    if header.section_alignment == 0 || header.size_of_image == 0 || header.size_of_headers == 0 || header.size_of_headers > header.size_of_image
    {
        let error = io::Error::new(io::ErrorKind::InvalidData, format!("Invalid optional-header layout: image size={}, header size={}, section alignment={}.", header.size_of_image, header.size_of_headers, header.section_alignment));
        let _ = error_handle::handle_std_error(&error, "Querying process optional header", print_errors);

        return Err(error);
    }

    if !header.size_of_image.is_multiple_of(header.section_alignment)
    {
        let error = io::Error::new(io::ErrorKind::InvalidData, "SizeOfImage is not a multiple of SectionAlignment.");
        let _ = error_handle::handle_std_error(&error, "Querying process optional header", print_errors);

        return Err(error);
    }

    if header.entry_point_rva >= header.size_of_image
    {
        let error = io::Error::new(io::ErrorKind::InvalidData, "AddressOfEntryPoint lies outside SizeOfImage.");
        let _ = error_handle::handle_std_error(&error, "Querying process optional header", print_errors);

        return Err(error);
    }

    if declared_end_address - image_base_address > header.size_of_headers as usize
    {
        let error = io::Error::new(io::ErrorKind::InvalidData, "The declared optional header extends beyond SizeOfHeaders.");
        let _ = error_handle::handle_std_error(&error, "Querying process optional header", print_errors);

        return Err(error);
    }

    if image_base_address.checked_add(header.size_of_image as usize).is_none()
    {
        let error = io::Error::new(io::ErrorKind::InvalidData, "The declared image range overflows the address range.");
        let _ = error_handle::handle_std_error(&error, "Querying process optional header", print_errors);

        return Err(error);
    }

    Ok(header)
}


/// Reads and validates the COFF header following a previously verified NT signature address; returns the native header and optionally reports failures.
/// SAFETY: The full header is read into an initialized, size-matched byte array before an unaligned local copy; IMAGE_FILE_HEADER contains only integer fields and Windows x64 uses the PE format's little-endian representation.
fn read_image_file_header(handle: BorrowedHandle<'_>, nt_headers_address: usize, print_errors: bool) -> io::Result<IMAGE_FILE_HEADER>
{

    let Some(file_header_address) = nt_headers_address.checked_add(PE_SIGNATURE.len()) else
    {
        let error = io::Error::new(io::ErrorKind::InvalidData, "The COFF file header address overflows the address range.");
        let _ = error_handle::handle_std_error(&error, "Querying process IMAGE_FILE_HEADER", print_errors);

        return Err(error);
    };

    let mut bytes = [0_u8; size_of::<IMAGE_FILE_HEADER>()];
    
    read_process_bytes(handle, file_header_address, &mut bytes, "NtReadVirtualMemory(IMAGE_FILE_HEADER)", print_errors)?;

    let header = unsafe
    {
        std::ptr::read_unaligned(bytes.as_ptr().cast::<IMAGE_FILE_HEADER>())
    };

    let minimum_optional_size = match header.Machine
    {
        IMAGE_FILE_MACHINE_I386 => offset_of!(IMAGE_OPTIONAL_HEADER32, DataDirectory),
        IMAGE_FILE_MACHINE_AMD64 => offset_of!(IMAGE_OPTIONAL_HEADER64, DataDirectory),
        _ =>
        {
            let error = io::Error::new(io::ErrorKind::InvalidData, format!("Unsupported PE machine type 0x{:04X}; expected x86 or x64.", header.Machine));
            let _ = error_handle::handle_std_error(&error, "Querying process IMAGE_FILE_HEADER", print_errors);

            return Err(error);
        }
    };

    if header.NumberOfSections == 0 || header.NumberOfSections as usize > MAX_IMAGE_SECTIONS
    {
        let error = io::Error::new(io::ErrorKind::InvalidData, format!("The PE declares {} sections; expected 1 through {MAX_IMAGE_SECTIONS}.", header.NumberOfSections));
        let _ = error_handle::handle_std_error(&error, "Querying process IMAGE_FILE_HEADER", print_errors);

        return Err(error);
    }

    if header.Characteristics & IMAGE_FILE_EXECUTABLE_IMAGE == 0
    {
        let error = io::Error::new(io::ErrorKind::InvalidData, "The COFF header does not mark the image as executable.");
        let _ = error_handle::handle_std_error(&error, "Querying process IMAGE_FILE_HEADER", print_errors);

        return Err(error);
    }

    if (header.SizeOfOptionalHeader as usize) < minimum_optional_size
    {
        let error = io::Error::new(io::ErrorKind::InvalidData, format!("The declared optional header is {} bytes; this machine type requires at least {minimum_optional_size}.", header.SizeOfOptionalHeader));
        let _ = error_handle::handle_std_error(&error, "Querying process IMAGE_FILE_HEADER", print_errors);

        return Err(error);
    }

    Ok(header)
}


/// Reads one PEB ImageBaseAddress field at the target's pointer width, validating address arithmetic, byte count, and a nonzero result; optionally reports failures.
fn read_image_base_address(handle: BorrowedHandle<'_>, peb_base_address: usize, is_wow64: bool, print_errors: bool) -> io::Result<usize>
{
    let (offset, width) = if is_wow64
    {
        (PEB32_IMAGE_BASE_OFFSET, size_of::<u32>())
    }
    else
    {
        (PEB64_IMAGE_BASE_OFFSET, size_of::<u64>())
    };

    let Some(field_address) = peb_base_address.checked_add(offset) else
    {
        let error = io::Error::new(io::ErrorKind::InvalidData, "The PEB image address field overflows the address range.");
        let _ = error_handle::handle_std_error(&error, "Reading PEB ImageBaseAddress", print_errors);
        
        return Err(error);
    };

    let mut bytes = [0_u8; 8];
    
    read_process_bytes(handle, field_address, &mut bytes[..width], "NtReadVirtualMemory(PEB ImageBaseAddress)", print_errors)?;

    let image_base_address = u64::from_le_bytes(bytes) as usize;

    if image_base_address == 0
    {
        let error = io::Error::new(io::ErrorKind::InvalidData, "The PEB reports a null main image address.");
        let _ = error_handle::handle_std_error(&error, "Reading PEB ImageBaseAddress", print_errors);

        return Err(error);
    }

    Ok(image_base_address)
}


#[cfg(test)]
mod tests
{
    use super::*;
    use crate::process_handle_tests::open_process;
    use std::os::windows::io::AsHandle;
    use windows_sys::Win32::System::Threading::PROCESS_VM_READ;


    /// Reads the common entry RVA from both PE32/PE32+ optional headers, accepts absent entry points, and rejects RVAs outside the declared image.
    #[test]
    fn pe_optional_headers_validate_entry_point_rvas() -> io::Result<()>
    {
        let handle = open_process(std::process::id(), PROCESS_VM_READ, false)?;

        for (machine, magic, optional_size) in [(IMAGE_FILE_MACHINE_I386, IMAGE_NT_OPTIONAL_HDR32_MAGIC, 224_u16), (IMAGE_FILE_MACHINE_AMD64, IMAGE_NT_OPTIONAL_HDR64_MAGIC, 240_u16)]
        {
            let mut bytes = vec![0_u8; 0x400];
            bytes[..2].copy_from_slice(b"MZ");
            bytes[0x3C..0x40].copy_from_slice(&0x80_u32.to_le_bytes());
            bytes[0x80..0x84].copy_from_slice(b"PE\0\0");
            bytes[0x84..0x86].copy_from_slice(&machine.to_le_bytes());
            bytes[0x86..0x88].copy_from_slice(&1_u16.to_le_bytes());
            bytes[0x94..0x96].copy_from_slice(&optional_size.to_le_bytes());
            bytes[0x96..0x98].copy_from_slice(&IMAGE_FILE_EXECUTABLE_IMAGE.to_le_bytes());
            bytes[0x98..0x9A].copy_from_slice(&magic.to_le_bytes());
            bytes[0xB8..0xBC].copy_from_slice(&0x1000_u32.to_le_bytes());
            bytes[0xD0..0xD4].copy_from_slice(&0x3000_u32.to_le_bytes());
            bytes[0xD4..0xD8].copy_from_slice(&0x400_u32.to_le_bytes());

            for entry_point_rva in [0_u32, 0x1234, 0x2FFF]
            {
                bytes[0xA8..0xAC].copy_from_slice(&entry_point_rva.to_le_bytes());
                let header = query_process_image_optional_header(handle.as_handle(), bytes.as_ptr() as usize, false)?;
                assert_eq!(header.entry_point_rva, entry_point_rva);
                assert_eq!(header.magic, magic);
            }

            for entry_point_rva in [0x3000_u32, u32::MAX]
            {
                bytes[0xA8..0xAC].copy_from_slice(&entry_point_rva.to_le_bytes());
                assert_eq!(query_process_image_optional_header(handle.as_handle(), bytes.as_ptr() as usize, false).unwrap_err().kind(), io::ErrorKind::InvalidData);
            }
        }

        Ok(())
    }
}
