use crate::process_pe_tests::signatures::{X64_INT3, X64_NOP, X64_RET};

/// Generic exact bytes or bit-masked bytes; debugger text is an optional input adapter normalized once during compilation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignaturePattern<'a>
{
    Bytes(&'a [u8]),
    Masked { bytes: &'a [u8], masks: &'a [u8] },
    Ida(&'a str),
    X64Dbg(&'a str),
}


/// A catalog label and its borrowed byte or debugger-style pattern; result records retain an owned copy of the label.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ByteSignature<'a>
{
    pub name: &'a str,
    pub pattern: SignaturePattern<'a>,
}

/// Catalog limits, independent of the target's memory-region size.
pub const MAX_SIGNATURES: usize = 256;
pub const MAX_PATTERN_BYTES: usize = 4096;
pub const MAX_PATTERN_TEXT: usize = MAX_PATTERN_BYTES * 4 + 2;
pub const MAX_SIGNATURE_NAME: usize = 128;

/// Eight consecutive NOP or breakpoint bytes identify padding candidates rather than instruction boundaries.
pub const X64_NOP_PADDING: [u8; 8] = [X64_NOP[0]; 8];
pub const X64_INT3_PADDING: [u8; 8] = [X64_INT3[0]; 8];

/// A call opcode, four unconstrained operand bytes, and a return opcode; zero mask bits ignore the corresponding value bits.
pub const X64_CALL_RET_BYTES: [u8; 6] = [0xE8, 0, 0, 0, 0, 0xC3];
pub const X64_CALL_RET_MASKS: [u8; 6] = [0xFF, 0, 0, 0, 0, 0xFF];

/// Extend this list with any labeled byte array or masked array; the matcher assigns no meaning to its contents.
pub const DEFAULT_SIGNATURES: &[ByteSignature<'static>] = &[
    ByteSignature { name: "x64.nop_padding", pattern: SignaturePattern::Bytes(&X64_NOP_PADDING) },
    ByteSignature { name: "x64.int3_padding", pattern: SignaturePattern::Bytes(&X64_INT3_PADDING) },
    ByteSignature { name: "x64.ret", pattern: SignaturePattern::Bytes(&X64_RET) },
    ByteSignature { name: "x64.relative_call_then_ret", pattern: SignaturePattern::Masked { bytes: &X64_CALL_RET_BYTES, masks: &X64_CALL_RET_MASKS } },
];
