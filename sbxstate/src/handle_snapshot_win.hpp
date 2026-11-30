#pragma once

#ifdef _WIN32

#include "sbxstate/archive.hpp"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <cstdint>
#include <string>
#include <vector>

namespace sbxstate::detail {

struct HandleRecord {
    std::uint64_t handle_value{0};
    std::uint16_t object_type_index{0};
    std::uint32_t granted_access{0};
    std::uint32_t attributes{0};
    bool duplicated{false};
    DWORD duplicate_error{ERROR_SUCCESS};
    bool type_query_succeeded{false};
    LONG type_query_status{0};
    std::string object_type;
    bool name_query_succeeded{false};
    LONG name_query_status{0};
    std::string object_name;
    bool file_position_attempted{false};
    bool file_position_available{false};
    std::int64_t file_position{0};
    LONG file_position_status{0};
    bool query_timed_out{false};
};

struct HandleSnapshot {
    std::vector<HandleRecord> handles;
    bool metadata_complete{true};
};

// Requires PROCESS_DUP_HANDLE on process. Object type/name/file-position queries run
// on a bounded worker thread. The table scan and waits share a total time budget;
// synchronous NT system-table queries are checked when they return but cannot be
// forcibly interrupted. If a worker remains stuck after its cancellation grace,
// this process disables later handle captures to prevent accumulating stuck workers.
Result<HandleSnapshot> CaptureProcessHandles(HANDLE process, DWORD process_id,
                                             std::uint32_t max_handles,
                                             std::uint32_t per_handle_timeout_ms,
                                             std::uint32_t total_timeout_ms);
std::string SerializeHandleSnapshotJson(DWORD process_id, std::uint32_t timeout_ms,
                                        const HandleSnapshot& snapshot);

} // namespace sbxstate::detail

#endif // _WIN32
