use super::{SignatureData, SignatureResult};
use super::consts::{ByteSignature, MAX_PATTERN_BYTES, MAX_PATTERN_TEXT, MAX_SIGNATURE_NAME, MAX_SIGNATURES, SignaturePattern};
use crate::error_handle;
use crate::process_memory_tests::helpers::read_region_chunks;
use crate::process_memory_tests::MemoryRegion;
use std::io;


/// Owned normalized bytes and a compact anchor skip table; exact patterns retain no mask allocation.
#[derive(Debug, Clone)]
pub struct CompiledSignature
{
    bytes: Vec<u8>,
    masks: Vec<u8>,
    shifts: [u16; 256],
    anchor: Option<(usize, usize)>,
    exact: bool,
}


/// Compiles bounded byte arrays or debugger-style hex patterns and locates their first match in local bytes.
impl CompiledSignature
{
    /// Normalizes a byte/masked/IDA/x64dbg pattern and builds its skip table; malformed or oversized input returns an optionally reported error.
    pub fn from_pattern(pattern: SignaturePattern<'_>, print_errors: bool) -> io::Result<Self>
    {
        let capacity = match pattern
        {
            SignaturePattern::Bytes(bytes) | SignaturePattern::Masked { bytes, .. } => bytes.len(),
            
            SignaturePattern::Ida(text) | SignaturePattern::X64Dbg(text) =>
            {
                if text.len() > MAX_PATTERN_TEXT || !text.is_ascii()
                {
                    return Err(signature_error(io::ErrorKind::InvalidInput, "Signature text must be ASCII and no longer than 16386 bytes.", print_errors));
                }

                text.len().min(MAX_PATTERN_BYTES)
            }
        };

        if capacity == 0 || capacity > MAX_PATTERN_BYTES
        {
            return Err(signature_error(io::ErrorKind::InvalidInput, "Supply a signature containing 1-4096 bytes.", print_errors));
        }

        let mut bytes = Vec::new();
        let mut masks = Vec::new();

        bytes.try_reserve_exact(capacity).map_err(|_| signature_error(io::ErrorKind::OutOfMemory, "Could not allocate signature bytes.", print_errors))?;
        masks.try_reserve_exact(capacity).map_err(|_| signature_error(io::ErrorKind::OutOfMemory, "Could not allocate signature masks.", print_errors))?;

        match pattern
        {
            SignaturePattern::Bytes(source) =>
            {
                bytes.extend_from_slice(source);
                masks.resize(source.len(), 0xFF);
            }

            SignaturePattern::Masked { bytes: source, masks: source_masks } =>
            {
                if source.len() != source_masks.len()
                {
                    return Err(signature_error(io::ErrorKind::InvalidInput, "Signature byte and bit-mask arrays must have equal lengths.", print_errors));
                }

                bytes.extend(source.iter().zip(source_masks).map(|(&byte, &mask)| byte & mask));
                masks.extend_from_slice(source_masks);
            }

            SignaturePattern::Ida(text) =>
            {
                for token in text.split_ascii_whitespace()
                {
                    let (value, mask) = match token.as_bytes()
                    {
                        [b'?'] => (0, 0),
                        [digit] if digit.is_ascii_hexdigit() => (decode_nibble(*digit, print_errors)?.0, 0xFF),
                        [high, low] =>
                        {
                            let (high_value, high_mask) = decode_nibble(*high, print_errors)?;
                            let (low_value, low_mask) = decode_nibble(*low, print_errors)?;
                            ((high_value << 4) | low_value, (high_mask << 4) | low_mask)
                        }

                        _ => return Err(signature_error(io::ErrorKind::InvalidInput, "IDA byte signatures require spaced one/two-digit hex bytes, ?, ??, or nibble wildcards; numeric word and string expressions are unsupported.", print_errors)),
                    };

                    if bytes.len() == MAX_PATTERN_BYTES
                    {
                        return Err(signature_error(io::ErrorKind::InvalidInput, "A signature exceeds the 4096-byte limit.", print_errors));
                    }

                    bytes.push(value);
                    masks.push(mask);
                }
            }

            SignaturePattern::X64Dbg(text) =>
            {
                let text = text.trim_ascii();
                let text = if text.starts_with('#') && text.ends_with('#') && text.len() >= 2
                {
                    &text[1..text.len() - 1]
                }
                else
                {
                    text
                };
                let mut high = None;

                for digit in text.bytes().filter(|byte| !byte.is_ascii_whitespace())
                {
                    let (value, mask) = decode_nibble(digit, print_errors)?;

                    if let Some((high_value, high_mask)) = high.take()
                    {
                        if bytes.len() == MAX_PATTERN_BYTES
                        {
                            return Err(signature_error(io::ErrorKind::InvalidInput, "A signature exceeds the 4096-byte limit.", print_errors));
                        }

                        bytes.push((high_value << 4) | value);
                        masks.push((high_mask << 4) | mask);
                    }
                    else
                    {
                        high = Some((value, mask));
                    }
                }

                if let Some((value, mask)) = high
                {
                    if bytes.len() == MAX_PATTERN_BYTES
                    {
                        return Err(signature_error(io::ErrorKind::InvalidInput, "A signature exceeds the 4096-byte limit.", print_errors));
                    }

                    bytes.push(value << 4);
                    masks.push(mask << 4);
                }

                if masks.iter().all(|&mask| mask == 0)
                {
                    return Err(signature_error(io::ErrorKind::InvalidInput, "x64dbg patterns require at least one specified nibble.", print_errors));
                }
            }
        }

        if bytes.is_empty()
        {
            return Err(signature_error(io::ErrorKind::InvalidInput, "A signature cannot be empty.", print_errors));
        }

        let exact = masks.iter().all(|&mask| mask == 0xFF);
        let mut anchor = None;
        let mut run_start = 0;
        let mut longest = 0;

        for (index, &mask) in masks.iter().enumerate()
        {
            if mask != 0xFF
            {
                run_start = index + 1;
            }
            else if index + 1 - run_start > longest
            {
                longest = index + 1 - run_start;
                anchor = Some((run_start, index));
            }
        }

        if anchor.is_none()
        {
            anchor = masks.iter().rposition(|&mask| mask != 0).map(|index| (0, index));
        }

        let mut shifts = [anchor.map_or(1, |(start, end)| (end - start + 1) as u16); 256];

        if let Some((start, end)) = anchor
        {
            for index in start..end
            {
                let distance = (end - index) as u16;

                match masks[index]
                {
                    0xFF => shifts[bytes[index] as usize] = distance,
                    0 => shifts.fill(distance),
                    mask =>
                    {
                        for (value, shift) in shifts.iter_mut().enumerate()
                        {
                            if value as u8 & mask == bytes[index]
                            {
                                *shift = distance;
                            }
                        }
                    }
                }
            }
        }

        if exact
        {
            masks = Vec::new();
        }

        Ok(Self { bytes, masks, shifts, anchor, exact })
    }


    /// Returns the first matching offset in successfully read bytes, including literal zeros and masked nibbles; short data returns None.
    pub fn find(&self, read_bytes: &[u8]) -> Option<usize>
    {
        if self.bytes.len() > read_bytes.len()
        {
            return None;
        }

        let Some((anchor_start, anchor)) = self.anchor else
        {
            return Some(0);
        };

        if self.bytes.len() == 1 && self.exact
        {
            return read_bytes.iter().position(|&byte| byte == self.bytes[0]);
        }

        let mut offset = 0;
        let last_offset = read_bytes.len() - self.bytes.len();
        let anchor_mask = if self.exact
        {
            0xFF
        }
        else
        {
            self.masks[anchor]
        };

        while offset <= last_offset
        {
            if anchor_start == anchor && anchor_mask == 0xFF
            {
                offset += read_bytes[offset + anchor..last_offset + anchor + 1].iter().position(|&byte| byte == self.bytes[anchor])?;
            }

            let value = read_bytes[offset + anchor];

            if value & anchor_mask == self.bytes[anchor]
            {
                let candidate = &read_bytes[offset..offset + self.bytes.len()];
                let matched = if self.exact
                {
                    candidate == self.bytes
                }
                else
                {
                    candidate.iter().zip(&self.bytes).zip(&self.masks).all(|((&actual, &expected), &mask)| actual & mask == expected)
                };

                if matched
                {
                    return Some(offset);
                }
            }

            offset += self.shifts[value as usize] as usize;
        }

        None
    }
}


/// Owned generic pattern list compiled once for reuse across local byte slices, memory regions, and processes.
#[derive(Debug)]
pub struct SignatureSet
{
    signatures: Vec<(String, CompiledSignature)>,
    overlap: usize,
}


/// Builds a bounded catalog and compares arbitrary byte buffers without debugger-specific behavior in the matching path.
impl SignatureSet
{
    /// Copies labels and compiles exact/masked bytes or optional text inputs once; the set no longer borrows its source list.
    pub fn new(signatures: &[ByteSignature<'_>], print_errors: bool) -> io::Result<Self>
    {
        if signatures.is_empty() || signatures.len() > MAX_SIGNATURES || signatures.iter().any(|signature| signature.name.is_empty() || signature.name.len() > MAX_SIGNATURE_NAME || signature.name.contains('\0'))
        {
            return Err(signature_error(io::ErrorKind::InvalidInput, "Supply 1-256 labeled signatures with nonempty names no longer than 128 bytes and without NULs.", print_errors));
        }

        let mut compiled = Vec::new();
        compiled.try_reserve_exact(signatures.len()).map_err(|_| signature_error(io::ErrorKind::OutOfMemory, "Could not allocate compiled signatures.", print_errors))?;
        let mut overlap = 0;

        for signature in signatures
        {
            let pattern = CompiledSignature::from_pattern(signature.pattern, print_errors)?;
            let mut name = String::new();
            
            name.try_reserve_exact(signature.name.len()).map_err(|_| signature_error(io::ErrorKind::OutOfMemory, "Could not allocate a signature label.", print_errors))?;
            name.push_str(signature.name);
            overlap = overlap.max(pattern.bytes.len() - 1);
            compiled.push((name, pattern));
        }

        Ok(Self { signatures: compiled, overlap })
    }


    /// Lazily yields each matching label and its first buffer-relative offset in catalog order, with no allocations or memory reads.
    pub fn find_matches<'a>(&'a self, bytes: &'a [u8]) -> impl Iterator<Item = (&'a str, usize)> + 'a
    {
        self.signatures.iter().filter_map(move |(name, pattern)| pattern.find(bytes).map(|offset| (name.as_str(), offset)))
    }
}


/// Matches selected patterns in a caller-chosen region suffix; Memory owns bounded chunk reads, and read_memory must fill each buffer or fail. Returns owned first-match outcomes or the first error.
pub fn scan_region_signatures(region: &MemoryRegion, start_offset: usize, signatures: &SignatureSet, read_memory: impl FnMut(usize, &mut [u8]) -> io::Result<()>, print_errors: bool) -> io::Result<SignatureData>
{
    let mut results = Vec::new();

    results.try_reserve_exact(signatures.signatures.len()).map_err(|_| signature_error(io::ErrorKind::OutOfMemory, "Could not allocate signature results.", print_errors))?;

    for (label, _) in &signatures.signatures
    {
        let mut name = String::new();

        name.try_reserve_exact(label.len()).map_err(|_| signature_error(io::ErrorKind::OutOfMemory, "Could not allocate a signature result label.", print_errors))?;
        name.push_str(label);
        results.push(SignatureResult { name, found: false, region_offset: None, address: None });
    }

    let scan_size = region.size.saturating_sub(start_offset);
    let mut remaining = signatures.signatures.iter().filter(|(_, pattern)| pattern.bytes.len() <= scan_size).count();
    let read_start = if remaining == 0 && start_offset <= region.size
    {
        region.size
    }
    else
    {
        start_offset
    };
    let bytes_read = read_region_chunks(region, read_start, signatures.overlap, read_memory, |window_offset, bytes|
    {
        for ((_, pattern), result) in signatures.signatures.iter().zip(&mut results)
        {
            if result.found || pattern.bytes.len() > scan_size
            {
                continue;
            }

            if let Some(offset) = pattern.find(bytes)
            {
                let region_offset = window_offset + offset;
                result.found = true;
                result.region_offset = Some(region_offset);
                result.address = Some(region.address + region_offset);
                remaining -= 1;
            }
        }

        remaining != 0
    }, print_errors)?;

    Ok(SignatureData { region: *region, scan_start_offset: start_offset, bytes_read, signatures: results })
}


/// Decodes one hex/wildcard nibble into normalized value/mask bits, preserving input errors through the shared reporting policy.
fn decode_nibble(digit: u8, print_errors: bool) -> io::Result<(u8, u8)>
{
    match digit
    {
        b'0'..=b'9' => Ok((digit - b'0', 0xF)),
        b'a'..=b'f' => Ok((digit - b'a' + 10, 0xF)),
        b'A'..=b'F' => Ok((digit - b'A' + 10, 0xF)),
        b'?' => Ok((0, 0)),
        _ => Err(signature_error(io::ErrorKind::InvalidInput, "Signature text contains an unsupported character; use hex digits, ?, and whitespace.", print_errors)),
    }
}


/// Constructs and optionally reports a signature parsing/scanning error without discarding its I/O kind.
fn signature_error(kind: io::ErrorKind, message: &str, print_errors: bool) -> io::Error
{
    let error = io::Error::new(kind, message);
    let _ = error_handle::handle_std_error(&error, "Scanning region signatures", print_errors);
    error
}
