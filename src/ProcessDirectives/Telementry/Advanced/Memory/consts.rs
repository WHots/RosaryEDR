/// Maximum new bytes requested by each streaming region read; the same buffer is reused until the scan returns.
pub const READ_CHUNK_SIZE: usize = 64 * 1024;

/// Maximum bytes retained between reads for comparisons that span chunk boundaries.
pub const MAX_READ_OVERLAP_SIZE: usize = 64 * 1024 - 1;

/// Maximum requested streaming buffer size, including new bytes and retained overlap; excludes pattern/result metadata.
pub const MAX_READ_BUFFER_SIZE: usize = 128 * 1024;

/// Rejects configuration that cannot make progress or fit a read/overlap allowance in the buffer.
const _: () =
{
    assert!(READ_CHUNK_SIZE > 0, "READ_CHUNK_SIZE must be greater than zero.");
    assert!(READ_CHUNK_SIZE <= MAX_READ_BUFFER_SIZE, "READ_CHUNK_SIZE must fit within MAX_READ_BUFFER_SIZE.");
    assert!(MAX_READ_OVERLAP_SIZE < MAX_READ_BUFFER_SIZE, "MAX_READ_OVERLAP_SIZE must leave room for new bytes in MAX_READ_BUFFER_SIZE.");
};