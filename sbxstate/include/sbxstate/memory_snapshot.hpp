#pragma once

#include "sbxstate/archive.hpp"

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

namespace sbxstate {

struct MemorySnapshotOptions {
    // Bounds the total payload from committed MEM_PRIVATE, writable MEM_IMAGE, and MEM_MAPPED.
    std::uint64_t max_captured_bytes{2ULL * 1024 * 1024 * 1024};
    // Bounds all recorded regions, including metadata-only image/mapped/reserved regions.
    std::uint32_t max_regions{10000};
    // Bound VirtualQueryEx work even when most address-space regions are not saved.
    std::uint64_t max_regions_scanned{1000000};
    // Bound serialized thread contexts independently of virtual-memory region counts.
    std::uint32_t max_threads{4096};
    // Bound the loaded-image metadata inventory.
    std::uint32_t max_modules{4096};
};

struct MemorySnapshotSummary {
    std::uint32_t process_id{0};
    std::string architecture;
    std::uint64_t regions_scanned{0};
    std::uint64_t payload_regions{0};
    std::uint64_t private_regions{0};
    std::uint64_t writable_image_regions{0};
    std::uint64_t mapped_regions{0};
    std::uint64_t captured_region_bytes{0};
    std::uint64_t private_committed_bytes{0};
    std::uint64_t writable_image_bytes{0};
    std::uint64_t mapped_bytes{0};
    std::uint64_t bytes_saved{0};
    std::uint64_t zero_bytes_omitted{0};
    std::uint64_t bytes_skipped{0};
    std::uint64_t system_bytes_excluded{0};
    std::uint64_t thread_count{0};
    std::uint64_t module_count{0};
    bool capture_complete{false};
    bool thread_contexts_saved{false};
    bool modules_saved{false};
    // The capture still cannot be restored: handles, boot identity, and complete
    // address-layout validation for a fresh process are not implemented.
    bool restore_ready{false};
};

// Captures committed MEM_PRIVATE, writable MEM_IMAGE, and committed MEM_MAPPED bytes
// from a process that the caller has already opened with query/read/suspend rights.
// Mapped-section sharing is not preserved. Fully readable zero pages are recorded in
// metadata and left as sparse holes when the destination filesystem supports sparse files.
// The API rejects the current process, suspends the target during capture, resumes it
// before publishing, and writes to a new, owner-protected directory atomically. It does
// not restore a process.
Result<MemorySnapshotSummary> CaptureProcessMemorySnapshot(
    HANDLE process,
    const std::string& destination_directory,
    const MemorySnapshotOptions& options = {});

} // namespace sbxstate
#endif // _WIN32
