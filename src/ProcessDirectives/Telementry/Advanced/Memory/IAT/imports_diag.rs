use super::{ImportApiHits, ImportLocation, ImportScanResult, UnresolvedImport};
use super::helpers::{iat_file_offset, read_import_name};
use super::super::helpers::{MemoryReader, memory_error};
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
        return Err(memory_error(io::ErrorKind::InvalidInput, "The import scan's image bounds are invalid.", print_errors));
    }

    let (directory_offset, width, machine) = match header.magic
    {
        0x10B => (96_usize, 4_usize, 0x014C_u16),
        0x20B => (112_usize, 8_usize, 0x8664_u16),
        _ => return Err(memory_error(io::ErrorKind::InvalidData, "The import scanner requires a PE32 or PE32+ image.", print_errors)),
    };

    let mut dos = [0_u8; 64];
    memory.read(0, &mut dos)?;
    let nt_rva = i32::from_le_bytes(dos[60..64].try_into().unwrap());

    if &dos[..2] != b"MZ" || nt_rva < 64
    {
        return Err(memory_error(io::ErrorKind::InvalidData, "The main image has invalid DOS headers.", print_errors));
    }

    let mut coff = [0_u8; 24];
    memory.read(nt_rva as usize, &mut coff)?;
    let optional_rva = nt_rva as usize + coff.len();
    let optional_size = u16::from_le_bytes(coff[20..22].try_into().unwrap()) as usize;

    if &coff[..4] != b"PE\0\0" || u16::from_le_bytes(coff[4..6].try_into().unwrap()) != machine || optional_size < directory_offset || optional_rva + optional_size > header.size_of_headers as usize || optional_rva + optional_size > memory.scan_size
    {
        return Err(memory_error(io::ErrorKind::InvalidData, "The main image's NT/optional headers are invalid or outside the scan range.", print_errors));
    }

    let mut optional = [0_u8; 64];
    memory.read(optional_rva, &mut optional)?;

    if u16::from_le_bytes(optional[..2].try_into().unwrap()) != header.magic || u32::from_le_bytes(optional[56..60].try_into().unwrap()) != header.size_of_image || u32::from_le_bytes(optional[60..64].try_into().unwrap()) != header.size_of_headers
    {
        return Err(memory_error(io::ErrorKind::InvalidData, "The optional header changed or disagrees with the collected image layout.", print_errors));
    }

    let mut count = [0_u8; 4];
    memory.read(optional_rva + directory_offset - 4, &mut count)?;
    let directory_count = u32::from_le_bytes(count) as usize;

    if directory_count > (optional_size - directory_offset) / 8
    {
        return Err(memory_error(io::ErrorKind::InvalidData, "NumberOfRvaAndSizes exceeds the declared optional header.", print_errors));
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
            return Err(memory_error(io::ErrorKind::InvalidData, "An import directory is invalid or exceeds the scan range.", print_errors));
        }

        directories[slot] = (rva, size, index == 13);
    }

    let mut targets = HashSet::new();

    targets.try_reserve(api_names.len()).map_err(|_| memory_error(io::ErrorKind::OutOfMemory, "Could not allocate API selectors.", print_errors))?;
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
                return Err(memory_error(io::ErrorKind::InvalidData, "An import directory exceeds the 4096-descriptor limit.", print_errors));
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
                    return Err(memory_error(io::ErrorKind::Unsupported, "Only RVA-based delay-import descriptors are supported.", print_errors));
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
                return Err(memory_error(io::ErrorKind::InvalidData, "An import descriptor has missing names/tables or misaligned thunks.", print_errors));
            }

            let table = ImportTable
            {
                lookup_rva,
                iat_rva,
                dll_name: read_import_name(memory, name_rva)?,
                delay_loaded,
            };

            scan_import_thunks(memory, &table, width, &mut state)?;
        }

        if !terminated
        {
            return Err(memory_error(io::ErrorKind::InvalidData, "An import directory lacks its terminating null descriptor.", print_errors));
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
        let iat_rva = table.iat_rva.checked_add(displacement).ok_or_else(|| memory_error(io::ErrorKind::InvalidData, "An IAT offset overflows.", print_errors))?;
        let mut pointer = [0_u8; 8];

        memory.read(iat_rva, &mut pointer[..width])?;

        let target_va = u64::from_le_bytes(pointer) as usize;
        let mut lookup = [0_u8; 8];

        if table.lookup_rva != 0
        {
            let lookup_rva = table.lookup_rva.checked_add(displacement).ok_or_else(|| memory_error(io::ErrorKind::InvalidData, "An import lookup offset overflows.", print_errors))?;
            memory.read(lookup_rva, &mut lookup[..width])?;
        }

        let value = u64::from_le_bytes(lookup);

        if (table.lookup_rva == 0 && target_va == 0) || (table.lookup_rva != 0 && value == 0)
        {
            if target_va != 0
            {
                return Err(memory_error(io::ErrorKind::InvalidData, "The IAT and import lookup table have inconsistent terminators.", print_errors));
            }

            return Ok(());
        }

        if state.result.entries_scanned >= MAX_IMPORT_ENTRIES
        {
            return Err(memory_error(io::ErrorKind::InvalidData, "The scan exceeds the 65536-import limit.", print_errors));
        }

        state.seen_slots.try_reserve(1).map_err(|_| memory_error(io::ErrorKind::OutOfMemory, "Could not allocate IAT slot tracking.", print_errors))?;

        if !state.seen_slots.insert(iat_rva)
        {
            return Err(memory_error(io::ErrorKind::InvalidData, "Import descriptors reference the same IAT slot more than once.", print_errors));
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
                return Err(memory_error(io::ErrorKind::InvalidData, "An ordinal import has nonzero reserved bits.", print_errors));
            }

            ordinal = Some(value as u16);
            None
        }
        else
        {
            if value > 0x7FFF_FFFF
            {
                return Err(memory_error(io::ErrorKind::InvalidData, "An import-name RVA has nonzero reserved bits.", print_errors));
            }

            let mut hint = [0_u8; 2];
            memory.read(value as usize, &mut hint)?;
            Some(read_import_name(memory, value as usize + hint.len())?)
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
            state.result.unresolved.try_reserve(1).map_err(|_| memory_error(io::ErrorKind::OutOfMemory, "Could not allocate unresolved imports.", print_errors))?;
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
            
            state.groups.try_reserve(1).map_err(|_| memory_error(io::ErrorKind::OutOfMemory, "Could not allocate import groups.", print_errors))?;
            state.result.imports.try_reserve(1).map_err(|_| memory_error(io::ErrorKind::OutOfMemory, "Could not allocate API matches.", print_errors))?;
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

        group.locations.try_reserve(1).map_err(|_| memory_error(io::ErrorKind::OutOfMemory, "Could not allocate import locations.", print_errors))?;
        group.locations.push(location);
        group.count = group.locations.len();
        state.result.total_hits += 1;
    }

    Err(memory_error(io::ErrorKind::InvalidData, "An import table lacks a terminating null thunk within the scan limit.", print_errors))
}