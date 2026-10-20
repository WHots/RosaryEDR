use crate::error_handle;
use crate::process_pe_tests::ProcessOptionalHeader;
use crate::process_pe_tests::sections::ProcessSection;
use std::io;

/// Upper bound including the terminating NUL for import DLL/API strings.
pub(super) const MAX_IMPORT_NAME: usize = 4096;

/// Bounded image reader; the callback must fill the entire supplied buffer or return an error.
pub(super) struct MemoryReader<F>
{
    pub image_base_address: usize,
    pub scan_size: usize,
    pub print_errors: bool,
    pub read_memory: F,
}


/// Shared range and string operations for native reads and deterministic parser fixtures.
impl<F: FnMut(usize, &mut [u8]) -> io::Result<()>> MemoryReader<F>
{
    /// Reads bytes at an image-relative offset only if the entire range fits the configured image prefix.
    pub fn read(&mut self, rva: usize, bytes: &mut [u8]) -> io::Result<()>
    {
        if rva.checked_add(bytes.len()).is_none_or(|end| end > self.scan_size) || self.image_base_address.checked_add(self.scan_size).is_none()
        {
            return Err(scan_error(io::ErrorKind::InvalidData, "An import read exceeds the scan range or overflows the address space.", self.print_errors));
        }

        if let Err(error) = (self.read_memory)(self.image_base_address + rva, bytes)
        {
            let _ = error_handle::handle_std_error(&error, "Reading process IAT data", self.print_errors);
            return Err(error);
        }

        Ok(())
    }


    /// Reads a nonempty NUL-terminated ASCII import name in small page-bounded chunks, with a 4096-byte total limit.
    pub fn read_name(&mut self, rva: usize) -> io::Result<String>
    {
        let mut name = Vec::new();
        let mut offset = rva;

        while name.len() < MAX_IMPORT_NAME
        {
            if offset >= self.scan_size || self.image_base_address.checked_add(offset).is_none()
            {
                return Err(scan_error(io::ErrorKind::InvalidData, "An import name is unterminated within the scan range.", self.print_errors));
            }

            let mut chunk = [0_u8; 64];
            let page_remaining = 4096 - ((self.image_base_address + offset) % 4096);
            let length = chunk.len().min(page_remaining).min(self.scan_size - offset).min(MAX_IMPORT_NAME - name.len());
            self.read(offset, &mut chunk[..length])?;
            let end = chunk[..length].iter().position(|&byte| byte == 0);
            let part = &chunk[..end.unwrap_or(length)];

            if !part.is_ascii()
            {
                return Err(scan_error(io::ErrorKind::InvalidData, "An import name contains non-ASCII bytes.", self.print_errors));
            }

            name.try_reserve(part.len()).map_err(|_| scan_error(io::ErrorKind::OutOfMemory, "Could not allocate an import name.", self.print_errors))?;
            name.extend_from_slice(part);

            if end.is_some()
            {
                if name.is_empty()
                {
                    return Err(scan_error(io::ErrorKind::InvalidData, "An import name is empty.", self.print_errors));
                }

                return String::from_utf8(name).map_err(|_| scan_error(io::ErrorKind::InvalidData, "An import name is not valid ASCII.", self.print_errors));
            }

            offset += length;
        }

        Err(scan_error(io::ErrorKind::InvalidData, "An import name exceeds the 4096-byte limit or lacks a terminator.", self.print_errors))
    }
}


/// Maps an entire IAT slot to a file offset when one header/section range backs it; overlapping mappings are rejected, and virtual-only bytes return None.
pub(super) fn iat_file_offset(rva: u32, width: usize, header: &ProcessOptionalHeader, sections: &[ProcessSection], print_errors: bool) -> io::Result<Option<u64>>
{
    let start = u64::from(rva);
    let end = start.checked_add(width as u64).ok_or_else(|| scan_error(io::ErrorKind::InvalidData, "The IAT slot range overflows.", print_errors))?;

    if end > u64::from(header.size_of_image)
    {
        return Err(scan_error(io::ErrorKind::InvalidData, "The IAT slot lies outside SizeOfImage.", print_errors));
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
            return Err(scan_error(io::ErrorKind::InvalidData, "Overlapping PE ranges make the IAT slot's file offset ambiguous.", print_errors));
        }

        if start >= section_start && end <= section_end && end - section_start <= u64::from(section.raw_data_size) && section.raw_data_offset != 0
        {
            result = Some(u64::from(section.raw_data_offset) + start - section_start);
        }
    }

    Ok(result)
}


/// Constructs and optionally reports a scanner error without discarding its I/O kind.
pub(super) fn scan_error(kind: io::ErrorKind, message: &str, print_errors: bool) -> io::Error
{
    let error = io::Error::new(kind, message);
    let _ = error_handle::handle_std_error(&error, "Scanning process imports", print_errors);
    error
}
