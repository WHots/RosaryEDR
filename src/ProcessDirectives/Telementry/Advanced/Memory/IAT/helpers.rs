use super::super::helpers::{MemoryReader, memory_error};
use crate::process_pe_tests::ProcessOptionalHeader;
use crate::process_pe_tests::sections::ProcessSection;
use std::io;

/// Upper bound including the terminating NUL for import DLL/API strings.
pub(super) const MAX_IMPORT_NAME: usize = 4096;


/// Reads a nonempty NUL-terminated ASCII import name at rva in small page-bounded chunks, with a 4096-byte total limit.
pub(super) fn read_import_name(memory: &mut MemoryReader<impl FnMut(usize, &mut [u8]) -> io::Result<()>>, rva: usize) -> io::Result<String>
{
    let mut name = Vec::new();
    let mut offset = rva;
    let print_errors = memory.print_errors;

    while name.len() < MAX_IMPORT_NAME
    {
        if offset >= memory.scan_size || memory.image_base_address.checked_add(offset).is_none()
        {
            return Err(memory_error(io::ErrorKind::InvalidData, "An import name is unterminated within the scan range.", print_errors));
        }

        let mut chunk = [0_u8; 64];
        let page_remaining = 4096 - ((memory.image_base_address + offset) % 4096);
        let length = chunk.len().min(page_remaining).min(memory.scan_size - offset).min(MAX_IMPORT_NAME - name.len());
        memory.read(offset, &mut chunk[..length])?;
        let end = chunk[..length].iter().position(|&byte| byte == 0);
        let part = &chunk[..end.unwrap_or(length)];

        if !part.is_ascii()
        {
            return Err(memory_error(io::ErrorKind::InvalidData, "An import name contains non-ASCII bytes.", print_errors));
        }

        name.try_reserve(part.len()).map_err(|_| memory_error(io::ErrorKind::OutOfMemory, "Could not allocate an import name.", print_errors))?;
        name.extend_from_slice(part);

        if end.is_some()
        {
            if name.is_empty()
            {
                return Err(memory_error(io::ErrorKind::InvalidData, "An import name is empty.", print_errors));
            }

            return String::from_utf8(name).map_err(|_| memory_error(io::ErrorKind::InvalidData, "An import name is not valid ASCII.", print_errors));
        }

        offset += length;
    }

    Err(memory_error(io::ErrorKind::InvalidData, "An import name exceeds the 4096-byte limit or lacks a terminator.", print_errors))
}


/// Maps an entire IAT slot to a file offset when one header/section range backs it; overlapping mappings are rejected, and virtual-only bytes return None.
pub(super) fn iat_file_offset(rva: u32, width: usize, header: &ProcessOptionalHeader, sections: &[ProcessSection], print_errors: bool) -> io::Result<Option<u64>>
{
    let start = u64::from(rva);
    let end = start.checked_add(width as u64).ok_or_else(|| memory_error(io::ErrorKind::InvalidData, "The IAT slot range overflows.", print_errors))?;

    if end > u64::from(header.size_of_image)
    {
        return Err(memory_error(io::ErrorKind::InvalidData, "The IAT slot lies outside SizeOfImage.", print_errors));
    }

    let mut mappings = usize::from(start < u64::from(header.size_of_headers));
    let mut result = (end <= u64::from(header.size_of_headers)).then_some(start);

    for section in sections
    {
        let section_start = u64::from(section.virtual_address);
        let section_end = section_start + u64::from(section.size);

        if section.size == 0 || start >= section_end || end <= section_start
        {
            continue;
        }

        mappings += 1;

        if mappings > 1
        {
            return Err(memory_error(io::ErrorKind::InvalidData, "Overlapping PE ranges make the IAT slot's file offset ambiguous.", print_errors));
        }

        if start >= section_start && end <= section_end && end - section_start <= u64::from(section.raw_data_size) && section.raw_data_offset != 0
        {
            result = Some(u64::from(section.raw_data_offset) + start - section_start);
        }
    }

    Ok(result)
}
