# Memory module: speed and memory efficiency

These instructions apply to this directory and its subdirectories, including `IAT/`.

## Primary design requirement

**Scan throughput and bounded memory use are primary requirements for every change in this module.** Targets can include games and other processes with many gigabytes of memory. Evaluate designs by bytes read, native calls, allocations, copies, and peak memory. Correctness, memory safety, and access checks remain mandatory constraints.

## Implementation rules

- Keep streaming scratch space proportional to configured chunk size plus required overlap. Never allocate a whole-region, whole-image, or whole-process byte copy for streaming analysis.
- Allocate scratch buffers during setup, reuse their capacity throughout the operation, and release them when the operation finishes or fails. Use Rust ownership and RAII for cleanup. Avoid freeing and reallocating a buffer for every chunk.
- Enforce `READ_CHUNK_SIZE`, `MAX_READ_OVERLAP_SIZE`, and `MAX_READ_BUFFER_SIZE` from `consts.rs`. Check address arithmetic, lengths, and combined capacity before allocating or reading. Reject invalid requests without silently reducing required coverage.
- Share successfully read bytes among checks that inspect the same range. Retain overlap locally instead of rereading it from the target. Coalesce reads only within checked readable bounds.
- Keep temporary allocations, buffer clones, string formatting, pattern parsing, and routine logging out of repeated byte-comparison loops. Prepare reusable state once. Required owned outputs must have deliberate, bounded growth.
- Reuse collected Generic/PE/region metadata when its snapshot is suitable. Use standalone region discovery when full Generic/PE collection is unnecessary. Memory owns discovery and reads; Signatures owns pattern compilation and comparison.
- Retain only metadata and results needed by callers. Release intermediate collections when their phase ends. Account for metadata, results, caches, and concurrent buffers separately from the streaming buffer cap.
- Stop when requested work is complete. Preserve required scan bounds, cross-chunk matches, exact-transfer checks, and errors. Read failures must not become successful negative scan results. Avoid unbounded retries, queues, caches, or worker counts.

## Performance validation

Before changing read sizes, algorithms, caching, or concurrency for performance, compare release builds on equivalent workloads. Include large scans with absent patterns, early/late matches, repetitive or wildcard-heavy data, and chunk-boundary matches where applicable.

Record the workload, configuration, elapsed time or throughput, bytes transferred, native-read count, and peak temporary memory; measure allocations when relevant. Clearly identify anything not measured. Functional tests establish correctness, not scan throughput.

Prefer the simplest implementation that meets these requirements. Add complexity only for a demonstrated benefit, and account for the total memory of every concurrent operation. Keep APIs, limits, and buffer lifetimes documented in `README.md`.
