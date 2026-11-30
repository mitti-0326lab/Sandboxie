#include "handle_snapshot_win.hpp"

#ifdef _WIN32

#include <algorithm>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <memory>
#include <mutex>
#include <new>
#include <process.h>
#include <sstream>
#include <string>
#include <vector>

namespace sbxstate::detail {
namespace {

using NtQuerySystemInformationFn = LONG(NTAPI*)(ULONG, PVOID, ULONG, PULONG);
using NtQueryObjectFn = LONG(NTAPI*)(HANDLE, ULONG, PVOID, ULONG, PULONG);
using NtQueryInformationFileFn = LONG(NTAPI*)(HANDLE, PVOID, PVOID, ULONG, ULONG);

constexpr ULONG kSystemExtendedHandleInformation = 64;
constexpr ULONG kObjectNameInformation = 1;
constexpr ULONG kObjectTypeInformation = 2;
constexpr ULONG kFilePositionInformation = 14;
constexpr LONG kStatusInfoLengthMismatch = static_cast<LONG>(0xC0000004U);
constexpr LONG kStatusBufferTooSmall = static_cast<LONG>(0xC0000023U);
constexpr LONG kStatusNoMemory = static_cast<LONG>(0xC0000017U);
constexpr std::size_t kInitialSystemBufferBytes = 64U * 1024U;
constexpr std::size_t kMaximumSystemBufferBytes = 256U * 1024U * 1024U;
constexpr std::size_t kInitialObjectBufferBytes = 4096U;
constexpr std::size_t kMaximumObjectBufferBytes = 64U * 1024U;
constexpr std::uint32_t kMaximumConfiguredHandles = 65536;
constexpr DWORD kCancellationGraceMs = 100;

std::mutex g_handle_capture_mutex;
bool g_unresponsive_query_worker_seen = false;

struct SystemHandleEntryCompat {
    PVOID object{};
    ULONG_PTR process_id{};
    ULONG_PTR handle_value{};
    ULONG granted_access{};
    USHORT creator_backtrace_index{};
    USHORT object_type_index{};
    ULONG handle_attributes{};
    ULONG reserved{};
};

struct SystemHandleInformationExCompat {
    ULONG_PTR number_of_handles{};
    ULONG_PTR reserved{};
    SystemHandleEntryCompat handles[1]{};
};

struct UnicodeStringCompat {
    USHORT length{};
    USHORT maximum_length{};
    PWSTR buffer{};
};

struct IoStatusBlockCompat {
    union {
        LONG status;
        PVOID pointer;
    } status_or_pointer{};
    ULONG_PTR information{};
};

struct FilePositionInformationCompat {
    LARGE_INTEGER current_byte_offset{};
};

struct ObjectQueryState {
    HANDLE duplicated_handle{};
    NtQueryObjectFn query_object{};
    NtQueryInformationFileFn query_file{};
    HandleRecord record;
};

ErrorInfo MakeError(ErrorCode code, const std::string& message, std::int64_t native = 0) {
    return ErrorInfo{code, native, message};
}

bool IsBufferSizeStatus(LONG status) {
    return status == kStatusInfoLengthMismatch || status == kStatusBufferTooSmall;
}

bool QueryUnicodeObject(HANDLE handle, ULONG info_class, NtQueryObjectFn query,
                        std::string& value, LONG& final_status) {
    std::vector<std::uint8_t> buffer(kInitialObjectBufferBytes);
    ULONG returned = 0;
    LONG status = 0;
    for (unsigned attempt = 0; attempt < 8; ++attempt) {
        returned = 0;
        status = query(handle, info_class, buffer.data(), static_cast<ULONG>(buffer.size()), &returned);
        if (status >= 0) break;
        if (!IsBufferSizeStatus(status)) {
            final_status = status;
            return false;
        }
        const std::size_t doubled = buffer.size() > kMaximumObjectBufferBytes / 2U
            ? kMaximumObjectBufferBytes : buffer.size() * 2U;
        const std::size_t needed = returned > buffer.size()
            ? static_cast<std::size_t>(returned) : doubled;
        if (needed <= buffer.size() || needed > kMaximumObjectBufferBytes) {
            final_status = status;
            return false;
        }
        buffer.resize(needed);
    }
    if (status < 0) {
        final_status = status;
        return false;
    }
    if (buffer.size() < sizeof(UnicodeStringCompat)) {
        final_status = kStatusInfoLengthMismatch;
        return false;
    }
    const auto* name = reinterpret_cast<const UnicodeStringCompat*>(buffer.data());
    if ((name->length % sizeof(wchar_t)) != 0 || name->length > name->maximum_length) {
        final_status = kStatusInfoLengthMismatch;
        return false;
    }
    if (name->length == 0) {
        value.clear();
        final_status = status;
        return true;
    }
    if (name->buffer == nullptr) {
        final_status = kStatusInfoLengthMismatch;
        return false;
    }
    const std::uintptr_t buffer_begin = reinterpret_cast<std::uintptr_t>(buffer.data());
    const std::uintptr_t buffer_end = buffer_begin + buffer.size();
    const std::uintptr_t name_begin = reinterpret_cast<std::uintptr_t>(name->buffer);
    if (name_begin < buffer_begin || name_begin > buffer_end ||
        static_cast<std::uintptr_t>(name->length) > buffer_end - name_begin) {
        final_status = kStatusInfoLengthMismatch;
        return false;
    }
    const int required = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, name->buffer,
        static_cast<int>(name->length / sizeof(wchar_t)), nullptr, 0, nullptr, nullptr);
    if (required <= 0) {
        final_status = static_cast<LONG>(GetLastError());
        return false;
    }
    std::string converted(static_cast<std::size_t>(required), '\0');
    if (WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, name->buffer,
            static_cast<int>(name->length / sizeof(wchar_t)), converted.data(), required,
            nullptr, nullptr) != required) {
        final_status = static_cast<LONG>(GetLastError());
        return false;
    }
    value = std::move(converted);
    final_status = status;
    return true;
}

bool IsFileObject(const std::string& object_type) {
    return object_type == "File";
}

unsigned __stdcall QueryObjectWorker(void* argument) {
    std::unique_ptr<std::shared_ptr<ObjectQueryState>> holder(
        static_cast<std::shared_ptr<ObjectQueryState>*>(argument));
    const std::shared_ptr<ObjectQueryState> state = *holder;
    try {
        state->record.type_query_succeeded = QueryUnicodeObject(
            state->duplicated_handle, kObjectTypeInformation, state->query_object,
            state->record.object_type, state->record.type_query_status);
        state->record.name_query_succeeded = QueryUnicodeObject(
            state->duplicated_handle, kObjectNameInformation, state->query_object,
            state->record.object_name, state->record.name_query_status);
        if (state->record.type_query_succeeded && IsFileObject(state->record.object_type)) {
            state->record.file_position_attempted = true;
            if (state->query_file == nullptr) {
                state->record.file_position_status = kStatusInfoLengthMismatch;
            } else {
                IoStatusBlockCompat io_status{};
                FilePositionInformationCompat position{};
                const LONG status = state->query_file(state->duplicated_handle, &io_status,
                    &position, static_cast<ULONG>(sizeof(position)), kFilePositionInformation);
                state->record.file_position_status = status;
                if (status >= 0) {
                    state->record.file_position_available = true;
                    state->record.file_position = position.current_byte_offset.QuadPart;
                }
            }
        }
    } catch (...) {
        if (!state->record.type_query_succeeded) state->record.type_query_status = kStatusNoMemory;
        if (!state->record.name_query_succeeded) state->record.name_query_status = kStatusNoMemory;
        if (state->record.file_position_attempted && !state->record.file_position_available)
            state->record.file_position_status = kStatusNoMemory;
    }
    if (state->duplicated_handle != nullptr) {
        CloseHandle(state->duplicated_handle);
        state->duplicated_handle = nullptr;
    }
    return 0;
}

std::string JsonEscape(const std::string& value) {
    std::ostringstream out;
    for (const unsigned char character : value) {
        switch (character) {
        case '"': out << "\\\""; break;
        case '\\': out << "\\\\"; break;
        case '\b': out << "\\b"; break;
        case '\f': out << "\\f"; break;
        case '\n': out << "\\n"; break;
        case '\r': out << "\\r"; break;
        case '\t': out << "\\t"; break;
        default:
            if (character < 0x20U) {
                constexpr char digits[] = "0123456789ABCDEF";
                out << "\\u00" << digits[(character >> 4U) & 0x0fU] << digits[character & 0x0fU];
            } else {
                out << static_cast<char>(character);
            }
            break;
        }
    }
    return out.str();
}

} // namespace

Result<HandleSnapshot> CaptureProcessHandles(HANDLE process, DWORD process_id,
                                             std::uint32_t max_handles,
                                             std::uint32_t per_handle_timeout_ms,
                                             std::uint32_t total_timeout_ms) {
    if (process == nullptr || process == INVALID_HANDLE_VALUE || process_id == 0 ||
        max_handles == 0 || max_handles > kMaximumConfiguredHandles ||
        per_handle_timeout_ms == 0 || per_handle_timeout_ms == INFINITE || total_timeout_ms == 0) {
        return Result<HandleSnapshot>::Failure(MakeError(
            ErrorCode::InvalidArgument, "ハンドル取得に必要な引数または上限が不正です"));
    }
    std::unique_lock<std::mutex> capture_lock(g_handle_capture_mutex, std::try_to_lock);
    if (!capture_lock.owns_lock()) {
        return Result<HandleSnapshot>::Failure(MakeError(
            ErrorCode::IoError, "別のハンドル取得が進行中のため、同時取得を拒否しました"));
    }
    if (g_unresponsive_query_worker_seen) {
        return Result<HandleSnapshot>::Failure(MakeError(
            ErrorCode::IoError, "停止しない照会ワーカーが以前検出されたため、このプロセスでは以後のハンドル取得を無効化しました"));
    }
    const HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    const auto query_system = reinterpret_cast<NtQuerySystemInformationFn>(
        ntdll == nullptr ? nullptr : GetProcAddress(ntdll, "NtQuerySystemInformation"));
    const auto query_object = reinterpret_cast<NtQueryObjectFn>(
        ntdll == nullptr ? nullptr : GetProcAddress(ntdll, "NtQueryObject"));
    const auto query_file = reinterpret_cast<NtQueryInformationFileFn>(
        ntdll == nullptr ? nullptr : GetProcAddress(ntdll, "NtQueryInformationFile"));
    if (query_system == nullptr || query_object == nullptr) {
        return Result<HandleSnapshot>::Failure(MakeError(
            ErrorCode::IoError, "必要なNT handle query APIを解決できません", GetLastError()));
    }

    const ULONGLONG started = GetTickCount64();
    std::vector<std::uint8_t> system_buffer(kInitialSystemBufferBytes);
    ULONG returned = 0;
    LONG status = 0;
    bool queried = false;
    for (unsigned attempt = 0; attempt < 16; ++attempt) {
        if (GetTickCount64() - started >= total_timeout_ms) {
            return Result<HandleSnapshot>::Failure(MakeError(
                ErrorCode::LimitExceeded, "システムハンドル表の取得が全体タイムアウトを超えました"));
        }
        if (system_buffer.size() > std::numeric_limits<ULONG>::max()) {
            return Result<HandleSnapshot>::Failure(MakeError(
                ErrorCode::LimitExceeded, "システムハンドル表のバッファーが大きすぎます"));
        }
        returned = 0;
        status = query_system(kSystemExtendedHandleInformation, system_buffer.data(),
            static_cast<ULONG>(system_buffer.size()), &returned);
        if (GetTickCount64() - started >= total_timeout_ms) {
            return Result<HandleSnapshot>::Failure(MakeError(
                ErrorCode::LimitExceeded, "システムハンドル表の取得が全体タイムアウトを超えました"));
        }
        if (status >= 0) {
            queried = true;
            break;
        }
        if (!IsBufferSizeStatus(status)) {
            return Result<HandleSnapshot>::Failure(MakeError(
                ErrorCode::IoError, "SystemExtendedHandleInformationを取得できません", status));
        }
        const std::size_t doubled = system_buffer.size() > kMaximumSystemBufferBytes / 2U
            ? kMaximumSystemBufferBytes : system_buffer.size() * 2U;
        const std::size_t needed = returned > system_buffer.size()
            ? static_cast<std::size_t>(returned) : doubled;
        if (needed <= system_buffer.size() || needed > kMaximumSystemBufferBytes) {
            return Result<HandleSnapshot>::Failure(MakeError(
                ErrorCode::LimitExceeded, "システムハンドル表が256 MiBの安全上限を超えました", status));
        }
        system_buffer.resize(needed);
    }
    if (!queried) {
        return Result<HandleSnapshot>::Failure(MakeError(
            ErrorCode::IoError, "システムハンドル表のサイズ取得が上限回数を超えました", status));
    }
    constexpr std::size_t header_size = offsetof(SystemHandleInformationExCompat, handles);
    if (system_buffer.size() < header_size) {
        return Result<HandleSnapshot>::Failure(MakeError(
            ErrorCode::InvalidArchive, "システムハンドル表のヘッダーが短すぎます"));
    }
    const auto* information = reinterpret_cast<const SystemHandleInformationExCompat*>(system_buffer.data());
    const std::size_t available_entries = (system_buffer.size() - header_size) /
        sizeof(SystemHandleEntryCompat);
    if (information->number_of_handles > available_entries) {
        return Result<HandleSnapshot>::Failure(MakeError(
            ErrorCode::InvalidArchive, "システムハンドル表の件数とバッファー長が一致しません"));
    }

    HandleSnapshot snapshot;
    snapshot.handles.reserve(std::min<std::size_t>(max_handles, 256U));
    for (ULONG_PTR i = 0; i < information->number_of_handles; ++i) {
        if (GetTickCount64() - started >= total_timeout_ms) {
            return Result<HandleSnapshot>::Failure(MakeError(
                ErrorCode::LimitExceeded, "システムハンドル表の走査が全体タイムアウトを超えました"));
        }
        const SystemHandleEntryCompat& entry = information->handles[i];
        if (entry.process_id != static_cast<ULONG_PTR>(process_id)) continue;
        if (snapshot.handles.size() >= max_handles) {
            return Result<HandleSnapshot>::Failure(MakeError(
                ErrorCode::LimitExceeded, "対象プロセスのハンドル数が設定上限を超えました"));
        }
        HandleRecord record{};
        record.handle_value = static_cast<std::uint64_t>(entry.handle_value);
        record.object_type_index = entry.object_type_index;
        record.granted_access = entry.granted_access;
        record.attributes = entry.handle_attributes;
        HANDLE duplicate = nullptr;
        if (!DuplicateHandle(process, reinterpret_cast<HANDLE>(entry.handle_value),
                GetCurrentProcess(), &duplicate, 0, FALSE, DUPLICATE_SAME_ACCESS)) {
            record.duplicate_error = GetLastError();
            snapshot.metadata_complete = false;
            snapshot.handles.push_back(std::move(record));
            continue;
        }
        if (GetTickCount64() - started >= total_timeout_ms) {
            CloseHandle(duplicate);
            return Result<HandleSnapshot>::Failure(MakeError(
                ErrorCode::LimitExceeded, "ハンドル複製が全体タイムアウトを超えました"));
        }
        record.duplicated = true;
        auto state = std::make_shared<ObjectQueryState>();
        state->duplicated_handle = duplicate;
        state->query_object = query_object;
        state->query_file = query_file;
        state->record = record;
        auto* argument = new (std::nothrow) std::shared_ptr<ObjectQueryState>(state);
        if (argument == nullptr) {
            CloseHandle(duplicate);
            return Result<HandleSnapshot>::Failure(MakeError(
                ErrorCode::IoError, "ハンドル照会ワーカーの引数を確保できません", ERROR_NOT_ENOUGH_MEMORY));
        }
        const std::uintptr_t worker_value = _beginthreadex(nullptr, 0, QueryObjectWorker, argument, 0, nullptr);
        if (worker_value == 0) {
            const int error = errno;
            delete argument;
            CloseHandle(duplicate);
            return Result<HandleSnapshot>::Failure(MakeError(
                ErrorCode::IoError, "ハンドル照会ワーカーを作成できません", error));
        }
        HANDLE worker = reinterpret_cast<HANDLE>(worker_value);
        const ULONGLONG elapsed_before_wait = GetTickCount64() - started;
        const ULONGLONG remaining_before_wait = elapsed_before_wait >= total_timeout_ms
            ? 0 : static_cast<ULONGLONG>(total_timeout_ms) - elapsed_before_wait;
        const DWORD wait_limit = static_cast<DWORD>(std::min<ULONGLONG>(
            per_handle_timeout_ms, remaining_before_wait));
        const DWORD wait = wait_limit == 0 ? WAIT_TIMEOUT : WaitForSingleObject(worker, wait_limit);
        if (wait == WAIT_TIMEOUT) {
            (void)CancelSynchronousIo(worker);
            const ULONGLONG elapsed_before_cancel_wait = GetTickCount64() - started;
            const ULONGLONG remaining_before_cancel_wait = elapsed_before_cancel_wait >= total_timeout_ms
                ? 0 : static_cast<ULONGLONG>(total_timeout_ms) - elapsed_before_cancel_wait;
            const DWORD cancellation_wait_limit = static_cast<DWORD>(std::min<ULONGLONG>(
                kCancellationGraceMs, remaining_before_cancel_wait));
            const DWORD cancellation_wait = cancellation_wait_limit == 0
                ? WAIT_TIMEOUT : WaitForSingleObject(worker, cancellation_wait_limit);
            if (cancellation_wait != WAIT_OBJECT_0) {
                g_unresponsive_query_worker_seen = true;
                CloseHandle(worker);
                return Result<HandleSnapshot>::Failure(MakeError(
                    ErrorCode::IoError, "NT照会がタイムアウトし、ワーカーが停止しません。安全のため取得を中止し、このプロセスの以後のハンドル取得も無効化しました",
                    WAIT_TIMEOUT));
            }
            if (GetTickCount64() - started >= total_timeout_ms) {
                CloseHandle(worker);
                return Result<HandleSnapshot>::Failure(MakeError(
                    ErrorCode::LimitExceeded, "ハンドル照会が全体タイムアウトを超えました"));
            }
            state->record.query_timed_out = true;
            state->record.type_query_succeeded = false;
            state->record.name_query_succeeded = false;
            snapshot.metadata_complete = false;
        } else if (wait != WAIT_OBJECT_0) {
            const DWORD error = GetLastError();
            g_unresponsive_query_worker_seen = true;
            CloseHandle(worker);
            return Result<HandleSnapshot>::Failure(MakeError(
                ErrorCode::IoError, "ハンドル照会ワーカーの待機に失敗しました。安全のためこのプロセスの以後のハンドル取得を無効化しました", error));
        }
        CloseHandle(worker);
        if (GetTickCount64() - started >= total_timeout_ms) {
            return Result<HandleSnapshot>::Failure(MakeError(
                ErrorCode::LimitExceeded, "ハンドル照会が全体タイムアウトを超えました"));
        }
        record = std::move(state->record);
        if (!record.type_query_succeeded || !record.name_query_succeeded ||
            (record.file_position_attempted && !record.file_position_available)) {
            snapshot.metadata_complete = false;
        }
        snapshot.handles.push_back(std::move(record));
    }
    if (GetTickCount64() - started >= total_timeout_ms) {
        return Result<HandleSnapshot>::Failure(MakeError(
            ErrorCode::LimitExceeded, "ハンドル情報の取得が全体タイムアウトを超えました"));
    }
    return Result<HandleSnapshot>::Success(std::move(snapshot));
}

std::string SerializeHandleSnapshotJson(DWORD process_id, std::uint32_t timeout_ms,
                                        const HandleSnapshot& snapshot) {
    std::ostringstream out;
    out << "{\"format\":\"sbxstate-process-handles\",\"format_version\":1"
        << ",\"process_id\":" << process_id
        << ",\"query_timeout_ms\":" << timeout_ms
        << ",\"metadata_complete\":" << (snapshot.metadata_complete ? "true" : "false")
        << ",\"handles\":[";
    for (std::size_t i = 0; i < snapshot.handles.size(); ++i) {
        if (i != 0) out << ',';
        const HandleRecord& handle = snapshot.handles[i];
        out << "{\"handle_value\":\"0x" << std::hex << std::uppercase
            << handle.handle_value << std::dec << "\",\"object_type_index\":"
            << handle.object_type_index << ",\"granted_access\":" << handle.granted_access
            << ",\"attributes\":" << handle.attributes
            << ",\"duplicated\":" << (handle.duplicated ? "true" : "false")
            << ",\"duplicate_error\":" << handle.duplicate_error
            << ",\"type_query_succeeded\":" << (handle.type_query_succeeded ? "true" : "false")
            << ",\"type_query_status\":" << handle.type_query_status << ",\"object_type\":";
        if (handle.type_query_succeeded) out << '"' << JsonEscape(handle.object_type) << '"';
        else out << "null";
        out << ",\"name_query_succeeded\":" << (handle.name_query_succeeded ? "true" : "false")
            << ",\"name_query_status\":" << handle.name_query_status << ",\"object_name\":";
        if (handle.name_query_succeeded) out << '"' << JsonEscape(handle.object_name) << '"';
        else out << "null";
        out << ",\"file_position_attempted\":" << (handle.file_position_attempted ? "true" : "false")
            << ",\"file_position_available\":" << (handle.file_position_available ? "true" : "false")
            << ",\"file_position\":";
        if (handle.file_position_available) out << handle.file_position;
        else out << "null";
        out << ",\"file_position_status\":" << handle.file_position_status
            << ",\"query_timed_out\":" << (handle.query_timed_out ? "true" : "false") << '}';
    }
    out << "]}\n";
    return out.str();
}

} // namespace sbxstate::detail

#endif // _WIN32
