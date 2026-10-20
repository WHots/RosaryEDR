use super::{ImportApiHits, ImportLocation, ImportScanResult, UnresolvedImport};
use super::helpers::{MemoryReader, iat_file_offset, scan_error};
use crate::process_pe_tests::ProcessOptionalHeader;
use crate::process_pe_tests::sections::ProcessSection;
use std::collections::{HashMap, HashSet};
use std::io;

/// Limits total work and retained locations across ordinary and delay-load tables.
const MAX_IMPORT_ENTRIES: usize = 65_536;

/// Bounds descriptor traversal separately for each import directory.
const MAX_IMPORT_DESCRIPTORS: usize = 4096;

/// One DLL's paired lookup/address tables; a zero lookup RVA preserves unidentified slots.
struct ImportTable
{
    lookup_rva: usize,
    iat_rva: usize,
    dll_name: String,
    delay_loaded: bool,
}

/// Per-scan matching and duplicate detection, with borrowed layout/targets and owned output.
struct ImportScanState<'a>
{
    header: &'a ProcessOptionalHeader,
    sections: &'a [ProcessSection],
    targets: HashSet<&'a str>,
    seen_slots: HashSet<usize>,
    groups: HashMap<(String, String), usize>,
    result: ImportScanResult,
}


/// Traverses ordinary and delay-load imports within the reader's prefix; returns named matches and explicitly unresolved slots, or an error without partial results.
pub(super) fn scan_import_tables(memory: &mut MemoryReader<impl FnMut(usize, &mut [u8]) -> io::Result<()>>, header: &ProcessOptionalHeader, sections: &[ProcessSection], api_names: &[&str]) -> io::Result<ImportScanResult>
{
    let print_errors = memory.print_errors;

    if memory.image_base_address == 0 || memory.scan_size == 0 || memory.scan_size > header.size_of_image as usize || header.size_of_headers > header.size_of_image
    {
        return Err(scan_error(io::ErrorKind::InvalidInput, "The import scan's image bounds are invalid.", print_errors));
    }

    let (directory_offset, width, machine) = match header.magic
    {
        0x10B => (96_usize, 4_usize, 0x014C_u16),
        0x20B => (112_usize, 8_usize, 0x8664_u16),
        _ => return Err(scan_error(io::ErrorKind::InvalidData, "The import scanner requires a PE32 or PE32+ image.", print_errors)),
    };

    let mut dos = [0_u8; 64];
    memory.read(0, &mut dos)?;
    let nt_rva = i32::from_le_bytes(dos[60..64].try_into().unwrap());

    if &dos[..2] != b"MZ" || nt_rva < 64
    {
        return Err(scan_error(io::ErrorKind::InvalidData, "The main image has invalid DOS headers.", print_errors));
    }

    let mut coff = [0_u8; 24];
    memory.read(nt_rva as usize, &mut coff)?;
    let optional_rva = nt_rva as usize + coff.len();
    let optional_size = u16::from_le_bytes(coff[20..22].try_into().unwrap()) as usize;

    if &coff[..4] != b"PE\0\0" || u16::from_le_bytes(coff[4..6].try_into().unwrap()) != machine || optional_size < directory_offset || optional_rva + optional_size > header.size_of_headers as usize || optional_rva + optional_size > memory.scan_size
    {
        return Err(scan_error(io::ErrorKind::InvalidData, "The main image's NT/optional headers are invalid or outside the scan range.", print_errors));
    }

    let mut optional = [0_u8; 64];
    memory.read(optional_rva, &mut optional)?;

    if u16::from_le_bytes(optional[..2].try_into().unwrap()) != header.magic || u32::from_le_bytes(optional[56..60].try_into().unwrap()) != header.size_of_image || u32::from_le_bytes(optional[60..64].try_into().unwrap()) != header.size_of_headers
    {
        return Err(scan_error(io::ErrorKind::InvalidData, "The optional header changed or disagrees with the collected image layout.", print_errors));
    }

    let mut count = [0_u8; 4];
    memory.read(optional_rva + directory_offset - 4, &mut count)?;
    let directory_count = u32::from_le_bytes(count) as usize;

    if directory_count > (optional_size - directory_offset) / 8
    {
        return Err(scan_error(io::ErrorKind::InvalidData, "NumberOfRvaAndSizes exceeds the declared optional header.", print_errors));
    }

    let mut directories = [(0_usize, 0_usize, false); 2];

    for (slot, index) in [1_usize, 13].into_iter().enumerate()
    {
        if directory_count <= index
        {
            continue;
        }

        let mut directory = [0_u8; 8];
        memory.read(optional_rva + directory_offset + index * 8, &mut directory)?;
        let rva = u32::from_le_bytes(directory[..4].try_into().unwrap()) as usize;
        let size = u32::from_le_bytes(directory[4..].try_into().unwrap()) as usize;

        if (rva == 0) != (size == 0) || rva.checked_add(size).is_none_or(|end| end > memory.scan_size)
        {
            return Err(scan_error(io::ErrorKind::InvalidData, "An import directory is invalid or exceeds the scan range.", print_errors));
        }

        directories[slot] = (rva, size, index == 13);
    }

    let mut targets = HashSet::new();
    targets.try_reserve(api_names.len()).map_err(|_| scan_error(io::ErrorKind::OutOfMemory, "Could not allocate API selectors.", print_errors))?;
    targets.extend(api_names.iter().copied());

    let mut state = ImportScanState
    {
        header,
        sections,
        targets,
        seen_slots: HashSet::new(),
        groups: HashMap::new(),
        result: ImportScanResult
        {
            imports: Vec::new(),
            total_hits: 0,
            entries_scanned: 0,
            unresolved: Vec::new(),
            name_coverage_complete: true,
        },
    };

    for (directory_rva, directory_size, delay_loaded) in directories
    {
        if directory_size == 0
        {
            continue;
        }

        let stride = if delay_loaded
        {
            32
        }
        else
        {
            20
        };
        let mut terminated = false;

        for index in 0..directory_size / stride
        {
            if index >= MAX_IMPORT_DESCRIPTORS
            {
                return Err(scan_error(io::ErrorKind::InvalidData, "An import directory exceeds the 4096-descriptor limit.", print_errors));
            }

            let mut descriptor = [0_u8; 32];
            memory.read(directory_rva + index * stride, &mut descriptor[..stride])?;

            if descriptor[..stride].iter().all(|&byte| byte == 0)
            {
                terminated = true;
                break;
            }

            let mut fields = [0_u32; 8];

            for (field, bytes) in fields.iter_mut().zip(descriptor.chunks_exact(4))
            {
                *field = u32::from_le_bytes(bytes.try_into().unwrap());
            }

            let addresses = if delay_loaded
            {
                if fields[0] != 1
                {
                    return Err(scan_error(io::ErrorKind::Unsupported, "Only RVA-based delay-import descriptors are supported.", print_errors));
                }

                [fields[4] as usize, fields[1] as usize, fields[3] as usize]
            }
            else
            {
                [fields[0] as usize, fields[3] as usize, fields[4] as usize]
            };

            let [lookup_rva, name_rva, iat_rva] = addresses;

            if name_rva == 0 || iat_rva == 0 || !iat_rva.is_multiple_of(width) || (lookup_rva != 0 && !lookup_rva.is_multiple_of(width))
            {
                return Err(scan_error(io::ErrorKind::InvalidData, "An import descriptor has missing names/tables or misaligned thunks.", print_errors));
            }

            let table = ImportTable
            {
                lookup_rva,
                iat_rva,
                dll_name: memory.read_name(name_rva)?,
                delay_loaded,
            };

            scan_import_thunks(memory, &table, width, &mut state)?;
        }

        if !terminated
        {
            return Err(scan_error(io::ErrorKind::InvalidData, "An import directory lacks its terminating null descriptor.", print_errors));
        }
    }

    state.result.name_coverage_complete = state.result.unresolved.is_empty();
    Ok(state.result)
}


/// Reads paired thunks using the target's pointer width, counts named matches once per slot, and retains unresolved names explicitly.
fn scan_import_thunks(memory: &mut MemoryReader<impl FnMut(usize, &mut [u8]) -> io::Result<()>>, table: &ImportTable, width: usize, state: &mut ImportScanState<'_>) -> io::Result<()>
{
    let print_errors = memory.print_errors;
    let ordinal_flag = if width == 8
    {
        1_u64 << 63
    }
    else
    {
        1_u64 << 31
    };

    for index in 0..=MAX_IMPORT_ENTRIES
    {
        let displacement = index * width;
        let iat_rva = table.iat_rva.checked_add(displacement).ok_or_else(|| scan_error(io::ErrorKind::InvalidData, "An IAT offset overflows.", print_errors))?;
        let mut pointer = [0_u8; 8];
        memory.read(iat_rva, &mut pointer[..width])?;
        let target_va = u64::from_le_bytes(pointer) as usize;
        let mut lookup = [0_u8; 8];

        if table.lookup_rva != 0
        {
            let lookup_rva = table.lookup_rva.checked_add(displacement).ok_or_else(|| scan_error(io::ErrorKind::InvalidData, "An import lookup offset overflows.", print_errors))?;
            memory.read(lookup_rva, &mut lookup[..width])?;
        }

        let value = u64::from_le_bytes(lookup);

        if (table.lookup_rva == 0 && target_va == 0) || (table.lookup_rva != 0 && value == 0)
        {
            if target_va != 0
            {
                return Err(scan_error(io::ErrorKind::InvalidData, "The IAT and import lookup table have inconsistent terminators.", print_errors));
            }

            return Ok(());
        }

        if state.result.entries_scanned >= MAX_IMPORT_ENTRIES
        {
            return Err(scan_error(io::ErrorKind::InvalidData, "The scan exceeds the 65536-import limit.", print_errors));
        }

        state.seen_slots.try_reserve(1).map_err(|_| scan_error(io::ErrorKind::OutOfMemory, "Could not allocate IAT slot tracking.", print_errors))?;

        if !state.seen_slots.insert(iat_rva)
        {
            return Err(scan_error(io::ErrorKind::InvalidData, "Import descriptors reference the same IAT slot more than once.", print_errors));
        }

        state.result.entries_scanned += 1;
        let mut ordinal = None;
        let api_name = if table.lookup_rva == 0
        {
            None
        }
        else if value & ordinal_flag != 0
        {
            if value & !(ordinal_flag | 0xFFFF) != 0
            {
                return Err(scan_error(io::ErrorKind::InvalidData, "An ordinal import has nonzero reserved bits.", print_errors));
            }

            ordinal = Some(value as u16);
            None
        }
        else
        {
            if value > 0x7FFF_FFFF
            {
                return Err(scan_error(io::ErrorKind::InvalidData, "An import-name RVA has nonzero reserved bits.", print_errors));
            }

            let mut hint = [0_u8; 2];
            memory.read(value as usize, &mut hint)?;
            Some(memory.read_name(value as usize + hint.len())?)
        };

        if api_name.as_ref().is_some_and(|name| !state.targets.contains(name.as_str()))
        {
            continue;
        }

        let location = ImportLocation
        {
            va: memory.image_base_address + iat_rva,
            rva: iat_rva as u32,
            file_offset: iat_file_offset(iat_rva as u32, width, state.header, state.sections, print_errors)?,
            target_va,
            delay_loaded: table.delay_loaded,
        };

        let Some(api_name) = api_name else
        {
            state.result.unresolved.try_reserve(1).map_err(|_| scan_error(io::ErrorKind::OutOfMemory, "Could not allocate unresolved imports.", print_errors))?;
            state.result.unresolved.push(UnresolvedImport
            {
                dll_name: table.dll_name.clone(),
                ordinal,
                location,
            });
            continue;
        };

        let key = (table.dll_name.to_ascii_lowercase(), api_name);
        let group_index = if let Some(&group_index) = state.groups.get(&key)
        {
            group_index
        }
        else
        {
            let group_index = state.result.imports.len();
            state.groups.try_reserve(1).map_err(|_| scan_error(io::ErrorKind::OutOfMemory, "Could not allocate import groups.", print_errors))?;
            state.result.imports.try_reserve(1).map_err(|_| scan_error(io::ErrorKind::OutOfMemory, "Could not allocate API matches.", print_errors))?;
            state.result.imports.push(ImportApiHits
            {
                dll_name: table.dll_name.clone(),
                api_name: key.1.clone(),
                count: 0,
                locations: Vec::new(),
            });
            state.groups.insert(key, group_index);
            group_index
        };

        let group = &mut state.result.imports[group_index];
        group.locations.try_reserve(1).map_err(|_| scan_error(io::ErrorKind::OutOfMemory, "Could not allocate import locations.", print_errors))?;
        group.locations.push(location);
        group.count = group.locations.len();
        state.result.total_hits += 1;
    }

    Err(scan_error(io::ErrorKind::InvalidData, "An import table lacks a terminating null thunk within the scan limit.", print_errors))
}


#[cfg(test)]
mod tests
{
    use super::*;


    /// Checks both target widths, duplicate selectors, per-slot counts, and independent VA/RVA/file-offset/pointer values.
    #[test]
    fn memory_imports_count_named_slots_for_both_pointer_widths() -> io::Result<()>
    {
        for is_32_bit in [false, true]
        {
            let (bytes, header, sections, base) = import_fixture(is_32_bit);
            let result = scan_fixture(&bytes, &header, &sections, base, bytes.len(), &["VirtualAlloc", "VirtualAlloc"])?;
            assert_eq!(result.entries_scanned, 3);
            assert_eq!(result.total_hits, 2);
            assert!(result.name_coverage_complete);
            assert_eq!(result.imports.len(), 1);
            let group = &result.imports[0];
            assert_eq!(group.dll_name, "KERNEL32.dll");
            assert_eq!(group.api_name, "VirtualAlloc");
            assert_eq!(group.count, 2);
            assert_eq!(group.locations[0], ImportLocation
            {
                va: base + 0x1300,
                rva: 0x1300,
                file_offset: Some(0x700),
                target_va: 0x7654_1000,
                delay_loaded: false,
            });

            let next_rva = if is_32_bit
            {
                0x1304
            }
            else
            {
                0x1308
            };

            assert_eq!(group.locations[1].rva, next_rva);
            let result = scan_fixture(&bytes, &header, &sections, base, bytes.len(), &["virtualalloc"])?;
            assert_eq!(result.total_hits, 0);
            assert!(result.name_coverage_complete);
        }

        Ok(())
    }


    /// Combines ordinary and delay slots for one DLL/API while retaining each location's table kind.
    #[test]
    fn memory_imports_include_rva_based_delay_tables() -> io::Result<()>
    {
        for is_32_bit in [false, true]
        {
            let (mut bytes, header, sections, base) = import_fixture(is_32_bit);
            let (directory, width) = if is_32_bit
            {
                (0x98 + 96, 4)
            }
            else
            {
                (0x98 + 112, 8)
            };

            for (offset, value) in [(directory + 13 * 8, 0x1500_u32), (directory + 13 * 8 + 4, 64), (0x1500, 1), (0x1504, 0x1200), (0x150C, 0x1600), (0x1510, 0x1700)]
            {
                bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
            }

            bytes[0x1600..0x1600 + width].copy_from_slice(&0x7654_4000_u64.to_le_bytes()[..width]);
            bytes[0x1700..0x1700 + width].copy_from_slice(&0x1400_u64.to_le_bytes()[..width]);
            let result = scan_fixture(&bytes, &header, &sections, base, bytes.len(), &["VirtualAlloc"])?;
            assert_eq!(result.total_hits, 3);
            assert_eq!(result.entries_scanned, 4);
            assert_eq!(result.imports.len(), 1);
            assert_eq!(result.imports[0].locations[2], ImportLocation
            {
                va: base + 0x1600,
                rva: 0x1600,
                file_offset: Some(0xA00),
                target_va: 0x7654_4000,
                delay_loaded: true,
            });
            bytes[0x1500..0x1504].fill(0);
            assert_eq!(scan_fixture(&bytes, &header, &sections, base, bytes.len(), &["VirtualAlloc"]).unwrap_err().kind(), io::ErrorKind::Unsupported);
        }

        Ok(())
    }


    /// Keeps ordinal and absent-lookup imports visible instead of claiming complete name coverage.
    #[test]
    fn memory_imports_preserve_unresolved_slots() -> io::Result<()>
    {
        for is_32_bit in [false, true]
        {
            let (mut bytes, header, sections, base) = import_fixture(is_32_bit);
            let (width, flag) = if is_32_bit
            {
                (4, 1_u64 << 31)
            }
            else
            {
                (8, 1_u64 << 63)
            };
            bytes[0x1100..0x1100 + width].copy_from_slice(&(flag | 42).to_le_bytes()[..width]);
            let result = scan_fixture(&bytes, &header, &sections, base, bytes.len(), &["VirtualAlloc"])?;
            assert_eq!(result.total_hits, 1);
            assert!(!result.name_coverage_complete);
            assert_eq!(result.unresolved.len(), 1);
            assert_eq!(result.unresolved[0].ordinal, Some(42));
            assert_eq!(result.unresolved[0].location.rva, 0x1300);
            bytes[0x1000..0x1004].fill(0);
            let result = scan_fixture(&bytes, &header, &sections, base, bytes.len(), &["VirtualAlloc"])?;
            assert_eq!(result.total_hits, 0);
            assert!(!result.name_coverage_complete);
            assert_eq!(result.unresolved.len(), 3);
            assert!(result.unresolved.iter().all(|entry| entry.ordinal.is_none()));
        }

        Ok(())
    }


    /// Rejects malformed directory lengths, out-of-range metadata, missing terminators, reserved bits, and duplicate slot aliases.
    #[test]
    fn memory_imports_reject_malformed_tables()
    {
        let (original, header, sections, base) = import_fixture(false);
        let directory = 0x98 + 112 + 8;
        let mut cases = Vec::new();
        let mut bytes = original.clone();
        bytes[directory..directory + 4].copy_from_slice(&0xFFFF_FFF0_u32.to_le_bytes());
        cases.push(bytes);
        let mut bytes = original.clone();
        bytes[directory + 4..directory + 8].copy_from_slice(&20_u32.to_le_bytes());
        cases.push(bytes);
        let mut bytes = original.clone();
        bytes[0x1318..0x1320].copy_from_slice(&123_u64.to_le_bytes());
        cases.push(bytes);
        let mut bytes = original.clone();
        bytes[0x1100..0x1108].copy_from_slice(&((1_u64 << 63) | (1_u64 << 30) | 42).to_le_bytes());
        cases.push(bytes);
        let mut bytes = original.clone();
        bytes[0x1100..0x1108].copy_from_slice(&(1_u64 << 32).to_le_bytes());
        cases.push(bytes);
        let mut bytes = original.clone();
        bytes[directory + 4..directory + 8].copy_from_slice(&60_u32.to_le_bytes());
        bytes.copy_within(0x1000..0x1014, 0x1014);
        cases.push(bytes);
        let mut bytes = original.clone();
        bytes[0x98 + 108..0x98 + 112].copy_from_slice(&17_u32.to_le_bytes());
        cases.push(bytes);
        let mut bytes = original.clone();
        bytes[0x1100..0x1108].copy_from_slice(&0x2FFD_u64.to_le_bytes());
        bytes[0x2FFF] = b'X';
        cases.push(bytes);

        for (index, bytes) in cases.iter().enumerate()
        {
            assert_eq!(scan_fixture(bytes, &header, &sections, base, bytes.len(), &["VirtualAlloc"]).unwrap_err().kind(), io::ErrorKind::InvalidData, "malformed case {index}");
        }
    }


    /// Distinguishes valid empty imports from an incomplete scan, including errors after earlier matches.
    #[test]
    fn memory_imports_fail_on_truncated_scans_and_reads() -> io::Result<()>
    {
        let (mut bytes, header, sections, base) = import_fixture(false);
        assert_eq!(scan_fixture(&bytes, &header, &sections, base, 0x1428, &["VirtualAlloc"]).unwrap_err().kind(), io::ErrorKind::InvalidData);
        assert_eq!(scan_fixture(&bytes[..0x1428], &header, &sections, base, bytes.len(), &["VirtualAlloc"]).unwrap_err().kind(), io::ErrorKind::UnexpectedEof);
        bytes[0x98 + 112 + 8..0x98 + 112 + 16].fill(0);
        let result = scan_fixture(&bytes, &header, &sections, base, bytes.len(), &["VirtualAlloc"])?;
        assert_eq!(result.entries_scanned, 0);
        assert_eq!(result.total_hits, 0);
        assert!(result.name_coverage_complete);
        Ok(())
    }


    /// Verifies file-backed, header, virtual-only, and ambiguous mappings for complete pointer-width slots.
    #[test]
    fn memory_imports_map_file_offsets_without_inventing_backing() -> io::Result<()>
    {
        let (mut bytes, header, mut sections, base) = import_fixture(false);
        sections[0].raw_data_size = 0x200;
        let result = scan_fixture(&bytes, &header, &sections, base, bytes.len(), &["VirtualAlloc"])?;
        assert!(result.imports[0].locations.iter().all(|location| location.file_offset.is_none()));
        sections[0].raw_data_size = 0x304;
        assert_eq!(iat_file_offset(0x1300, 8, &header, &sections, false)?, None);
        sections.push(sections[0]);
        assert_eq!(scan_fixture(&bytes, &header, &sections, base, bytes.len(), &["VirtualAlloc"]).unwrap_err().kind(), io::ErrorKind::InvalidData);
        sections.pop();
        bytes.copy_within(0x1300..0x1320, 0x300);
        bytes[0x1010..0x1014].copy_from_slice(&0x300_u32.to_le_bytes());
        let result = scan_fixture(&bytes, &header, &sections, base, bytes.len(), &["VirtualAlloc"])?;
        assert_eq!(result.imports[0].locations[0].file_offset, Some(0x300));
        Ok(())
    }


    /// Ensures overflowing image addresses are rejected before the read callback is invoked.
    #[test]
    fn memory_imports_reject_address_overflow_before_read()
    {
        let mut memory = MemoryReader
        {
            image_base_address: usize::MAX - 32,
            scan_size: 64,
            print_errors: false,
            read_memory: |_, _: &mut [u8]| panic!("overflowing read reached the callback"),
        };

        assert_eq!(memory.read(0, &mut [0; 8]).unwrap_err().kind(), io::ErrorKind::InvalidData);
    }


    /// Supplies a mapped-image fixture with three IAT slots, including two occurrences of one API.
    fn import_fixture(is_32_bit: bool) -> (Vec<u8>, ProcessOptionalHeader, Vec<ProcessSection>, usize)
    {
        let mut bytes = vec![0_u8; 0x3000];
        let (magic, machine, optional_size, directory, width, base) = if is_32_bit
        {
            (0x10B_u16, 0x014C_u16, 224_u16, 0x98 + 96, 4, 0x0040_0000)
        }
        else
        {
            (0x20B_u16, 0x8664_u16, 240_u16, 0x98 + 112, 8, 0x0001_4000_0000)
        };
        bytes[..2].copy_from_slice(b"MZ");
        bytes[0x80..0x84].copy_from_slice(b"PE\0\0");
        bytes[0x84..0x86].copy_from_slice(&machine.to_le_bytes());
        bytes[0x94..0x96].copy_from_slice(&optional_size.to_le_bytes());
        bytes[0x98..0x9A].copy_from_slice(&magic.to_le_bytes());

        for (offset, value) in [(0x3C, 0x80_u32), (0x98 + 56, 0x3000), (0x98 + 60, 0x400), (directory - 4, 16), (directory + 8, 0x1000), (directory + 12, 40), (0x1000, 0x1100), (0x100C, 0x1200), (0x1010, 0x1300)]
        {
            bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        }

        bytes[0x1200..0x120D].copy_from_slice(b"KERNEL32.dll\0");
        bytes[0x1402..0x140F].copy_from_slice(b"VirtualAlloc\0");
        bytes[0x1422..0x1435].copy_from_slice(b"WriteProcessMemory\0");

        for (index, name_rva) in [0x1400_u64, 0x1400, 0x1420].into_iter().enumerate()
        {
            let lookup = 0x1100 + index * width;
            let iat = 0x1300 + index * width;
            bytes[lookup..lookup + width].copy_from_slice(&name_rva.to_le_bytes()[..width]);
            bytes[iat..iat + width].copy_from_slice(&(0x7654_1000_u64 + index as u64 * 0x1000).to_le_bytes()[..width]);
        }

        let header = ProcessOptionalHeader
        {
            magic,
            size_of_image: 0x3000,
            size_of_headers: 0x400,
            section_alignment: 0x1000,
        };

        let section = ProcessSection
        {
            name: *b".idata\0\0",
            address: base + 0x1000,
            size: 0x1000,
            virtual_address: 0x1000,
            virtual_size: 0x1000,
            raw_data_size: 0x1000,
            raw_data_offset: 0x400,
            characteristics: 0,
        };
        (bytes, header, vec![section], base)
    }


    /// Runs the production parser against checked local bytes while preserving requested remote addresses and scan bounds.
    fn scan_fixture(bytes: &[u8], header: &ProcessOptionalHeader, sections: &[ProcessSection], base: usize, scan_size: usize, targets: &[&str]) -> io::Result<ImportScanResult>
    {
        let mut memory = MemoryReader
        {
            image_base_address: base,
            scan_size,
            print_errors: false,
            read_memory: |address: usize, destination: &mut [u8]|
            {
                let start = address.checked_sub(base).ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "Fixture address precedes its base."))?;
                let source = bytes.get(start..start + destination.len()).ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "Fixture read is truncated."))?;
                destination.copy_from_slice(source);
                Ok(())
            },
        };

        scan_import_tables(&mut memory, header, sections, targets)
    }
}
