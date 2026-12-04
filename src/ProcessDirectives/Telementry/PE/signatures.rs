pub use super::consts::{MZ_SIGNATURE, PE_SIGNATURE, X64_INT3, X64_NOP, X64_RET};


/// Searches successfully read bytes for an exact contiguous signature; returns false for empty signatures, insufficient data, or no match, without allocation or memory API calls.
pub fn contains_signature(read_bytes: &[u8], signature: &[u8]) -> bool
{
    if signature.is_empty() || signature.len() > read_bytes.len()
    {
        return false;
    }

    read_bytes.windows(signature.len()).any(|bytes| bytes == signature)
}
