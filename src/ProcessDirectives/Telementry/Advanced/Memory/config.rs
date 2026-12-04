/// Includes committed private allocations (`MEM_PRIVATE`) during region collection.
pub const SCAN_MEM_PRIVATE: bool = true;

/// Includes committed mapped views (`MEM_MAPPED`) during region collection.
pub const SCAN_MEM_MAPPED: bool = true;

/// Includes committed image mappings (`MEM_IMAGE`) during region collection.
pub const SCAN_MEM_IMAGE: bool = true;

/// Restricts collected `MEM_PRIVATE` regions to executable pages; set to false to include readable non-executable private regions.
pub const MEM_PRIVATE_EXECUTABLE_ONLY: bool = true;

/// Restricts collected `MEM_MAPPED` regions to executable pages; set to false to include readable non-executable mapped regions.
pub const MEM_MAPPED_EXECUTABLE_ONLY: bool = true;

/// Restricts collected `MEM_IMAGE` regions to executable pages; set to false to include readable non-executable image regions.
pub const MEM_IMAGE_EXECUTABLE_ONLY: bool = true;

/// Rejects configurations that disable all scannable allocation types.
const _: () =
{
    assert!(SCAN_MEM_PRIVATE || SCAN_MEM_MAPPED || SCAN_MEM_IMAGE, "Enable at least one memory type (MEM_PRIVATE, MEM_MAPPED, or MEM_IMAGE) in config.rs.");
};
