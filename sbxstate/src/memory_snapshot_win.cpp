#include "sbxstate/memory_snapshot.hpp"

#ifdef _WIN32

#include <tlhelp32.h>
#include <winternl.h>
#include <sddl.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <limits>
#include <sstream>
#include <string>
#include <system_error>
#include <utility>
#include <vector>

namespace sbxstate {
namespace {

namespace fs = std::filesystem;

using NtSuspendProcessFn = LONG(NTAPI*)(HANDLE);
using NtResumeProcessFn = LONG(NTAPI*)(HANDLE);
using NtQueryInformationProcessFn = LONG(NTAPI*)(HANDLE, ULONG, PVOID, ULONG, PULONG);
using NtQueryInformationThreadFn = LONG(NTAPI*)(HANDLE, ULONG, PVOID, ULONG, PULONG);

struct ProcessBasicInformationCompat {
    PVOID reserved1{};
    PVOID peb_base_address{};
    PVOID reserved2[2]{};
    ULONG_PTR process_id{};
    PVOID reserved3{};
};

struct ClientIdCompat {
    HANDLE process_id{};
    HANDLE thread_id{};
};

struct ThreadBasicInformationCompat {
    LONG exit_status{};
    PVOID teb_base_address{};
    ClientIdCompat client_id{};
    ULONG_PTR affinity_mask{};
    LONG priority{};
    LONG base_priority{};
};

struct ExcludedRange {
    ULONG_PTR base{0};
    std::uint64_t size{0};
    std::string kind;
};

struct ThreadLayout {
    DWORD id{0};
    ULONG_PTR teb{0};
    ULONG_PTR stack_base{0};
    ULONG_PTR stack_limit{0};
};

struct ByteRange {
    std::uint64_t offset{0};
    std::uint64_t size{0};
};

struct RegionRecord {
    ULONG_PTR base{0};
    ULONG_PTR allocation_base{0};
    std::uint64_t size{0};
    DWORD state{0};
    DWORD type{0};
    DWORD protect{0};
    DWORD allocation_protect{0};
    std::string capture_policy;
    std::uint64_t saved_bytes{0};
    std::uint64_t skipped_bytes{0};
    std::uint64_t excluded_bytes{0};
    std::string file;
    std::vector<ByteRange> unreadable_ranges;
};

const char* MemoryStateName(DWORD state) {
    if (state == MEM_COMMIT) return "MEM_COMMIT";
    if (state == MEM_RESERVE) return "MEM_RESERVE";
    if (state == MEM_FREE) return "MEM_FREE";
    return "MEM_UNKNOWN";
}

const char* MemoryTypeName(DWORD type) {
    if (type == MEM_PRIVATE) return "MEM_PRIVATE";
    if (type == MEM_IMAGE) return "MEM_IMAGE";
    if (type == MEM_MAPPED) return "MEM_MAPPED";
    return "MEM_UNKNOWN";
}

const char* CapturePolicyName(DWORD state, DWORD type) {
    if (state == MEM_COMMIT && type == MEM_PRIVATE) return "capture_committed_private_bytes";
    if (state == MEM_RESERVE && type == MEM_PRIVATE) return "record_private_reservation_only";
    if (type == MEM_IMAGE) return "record_image_layout_only";
    if (type == MEM_MAPPED) return "record_mapped_layout_only";
    return "record_metadata_only";
}

ErrorInfo MakeError(ErrorCode code, const std::string& message, std::int64_t native = 0) {
    return ErrorInfo{code, native, message};
}

std::int64_t LastErrorCode() {
    return static_cast<std::int64_t>(GetLastError());
}

void AddUnreadableRange(RegionRecord& region, std::uint64_t offset, std::uint64_t size) {
    if (size == 0) return;
    if (!region.unreadable_ranges.empty()) {
        ByteRange& previous = region.unreadable_ranges.back();
        if (previous.offset + previous.size == offset) {
            previous.size += size;
            return;
        }
    }
    region.unreadable_ranges.push_back(ByteRange{offset, size});
}

std::string HexAddress(ULONG_PTR value) {
    std::ostringstream out;
    out << "0x" << std::hex << std::uppercase << static_cast<std::uint64_t>(value);
    return out.str();
}

std::string UtcNow() {
    SYSTEMTIME value{};
    GetSystemTime(&value);
    std::ostringstream out;
    out << std::setfill('0') << std::setw(4) << value.wYear << '-'
        << std::setw(2) << value.wMonth << '-' << std::setw(2) << value.wDay << 'T'
        << std::setw(2) << value.wHour << ':' << std::setw(2) << value.wMinute << ':'
        << std::setw(2) << value.wSecond << '.' << std::setw(3) << value.wMilliseconds << 'Z';
    return out.str();
}

bool CreateOwnerProtectedDirectory(const fs::path& path, std::error_code& ec) {
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
            L"D:P(A;OICI;FA;;;OW)", SDDL_REVISION_1, &descriptor, nullptr)) {
        ec = std::error_code(static_cast<int>(GetLastError()), std::system_category());
        return false;
    }
    SECURITY_ATTRIBUTES attributes{};
    attributes.nLength = sizeof(attributes);
    attributes.lpSecurityDescriptor = descriptor;
    attributes.bInheritHandle = FALSE;
    const BOOL created = CreateDirectoryW(path.c_str(), &attributes);
    const DWORD error = created ? ERROR_SUCCESS : GetLastError();
    LocalFree(descriptor);
    if (!created) {
        if (error == ERROR_ALREADY_EXISTS || error == ERROR_FILE_EXISTS)
            ec = std::make_error_code(std::errc::file_exists);
        else
            ec = std::error_code(static_cast<int>(error), std::system_category());
        return false;
    }
    ec.clear();
    return true;
}

bool IsReparsePoint(const fs::path& path) {
    const DWORD attributes = GetFileAttributesW(path.c_str());
    return attributes == INVALID_FILE_ATTRIBUTES || (attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
}

class ProcessSuspension {
public:
    ProcessSuspension(HANDLE process, NtResumeProcessFn resume) : process_(process), resume_(resume) {}
    ProcessSuspension(const ProcessSuspension&) = delete;
    ProcessSuspension& operator=(const ProcessSuspension&) = delete;
    ~ProcessSuspension() { if (active_) (void)Resume(); }

    bool Activate() noexcept { active_ = true; return true; }
    LONG Resume() noexcept {
        if (!active_) return 0;
        const LONG status = resume_(process_);
        if (status >= 0) active_ = false;
        return status;
    }

private:
    HANDLE process_{};
    NtResumeProcessFn resume_{};
    bool active_{false};
};

class TemporaryDirectoryCleanup {
public:
    explicit TemporaryDirectoryCleanup(fs::path path) : path_(std::move(path)) {}
    TemporaryDirectoryCleanup(const TemporaryDirectoryCleanup&) = delete;
    TemporaryDirectoryCleanup& operator=(const TemporaryDirectoryCleanup&) = delete;
    ~TemporaryDirectoryCleanup() {
        std::error_code ec;
        fs::remove_all(path_, ec);
    }

private:
    fs::path path_;
};

bool GetArchitecture(HANDLE process, std::string& architecture, ErrorInfo& error) {
    SYSTEM_INFO native{};
    GetNativeSystemInfo(&native);
    if (native.wProcessorArchitecture != PROCESSOR_ARCHITECTURE_INTEL &&
        native.wProcessorArchitecture != PROCESSOR_ARCHITECTURE_AMD64) {
        error = MakeError(ErrorCode::InvalidArgument, "このメモリ取得スパイクはx86/x64 Windowsのみ対応します");
        return false;
    }
    BOOL target_wow64 = FALSE;
    if (!IsWow64Process(process, &target_wow64)) {
        error = MakeError(ErrorCode::IoError, "対象プロセスのアーキテクチャを確認できません", LastErrorCode());
        return false;
    }
    BOOL current_wow64 = FALSE;
    if (!IsWow64Process(GetCurrentProcess(), &current_wow64)) {
        error = MakeError(ErrorCode::IoError, "Agentのアーキテクチャを確認できません", LastErrorCode());
        return false;
    }
    const bool native_is_64 = native.wProcessorArchitecture == PROCESSOR_ARCHITECTURE_AMD64;
    const bool target_is_64 = native_is_64 && target_wow64 == FALSE;
    const bool current_is_64 = native_is_64 && current_wow64 == FALSE;
    if (native_is_64 && !current_is_64 && target_wow64 != FALSE) {
        error = MakeError(ErrorCode::InvalidArgument,
            "WoW64対象の64-bit PEB/TEBを安全に除外できないため、32-bit Agentからのメモリ取得を拒否しました");
        return false;
    }
    if (target_is_64 != current_is_64) {
        error = MakeError(ErrorCode::InvalidArgument, "対象と取得Agentのビット数が異なります。x86/x64を揃えてください");
        return false;
    }
    architecture = target_is_64 ? "x64" : "x86";
    return true;
}

bool AddExcludedRange(std::vector<ExcludedRange>& ranges, ULONG_PTR address,
                      DWORD page_size, const char* kind) {
    if (address == 0 || page_size == 0) return false;
    const ULONG_PTR mask = static_cast<ULONG_PTR>(page_size - 1U);
    const ULONG_PTR base = address & ~mask;
    const auto found = std::find_if(ranges.begin(), ranges.end(), [base](const ExcludedRange& range) {
        return range.base == base;
    });
    if (found == ranges.end()) ranges.push_back(ExcludedRange{base, page_size, kind});
    return true;
}

bool IsExcludedPage(ULONG_PTR address, const std::vector<ExcludedRange>& ranges) {
    for (const auto& range : ranges) {
        if (address >= range.base && static_cast<std::uint64_t>(address - range.base) < range.size) return true;
    }
    return false;
}

bool QueryTargetLayouts(HANDLE process, DWORD process_id, DWORD page_size,
                        std::vector<ExcludedRange>& excluded,
                        std::vector<ThreadLayout>& threads, ErrorInfo& error) {
    const HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    const auto query_process = reinterpret_cast<NtQueryInformationProcessFn>(
        ntdll == nullptr ? nullptr : GetProcAddress(ntdll, "NtQueryInformationProcess"));
    const auto query_thread = reinterpret_cast<NtQueryInformationThreadFn>(
        ntdll == nullptr ? nullptr : GetProcAddress(ntdll, "NtQueryInformationThread"));
    if (query_process == nullptr || query_thread == nullptr) {
        error = MakeError(ErrorCode::IoError, "必要なNT query APIを解決できません", LastErrorCode());
        return false;
    }

    ProcessBasicInformationCompat process_info{};
    const LONG process_status = query_process(process, 0, &process_info,
        static_cast<ULONG>(sizeof(process_info)), nullptr);
    if (process_status < 0 || process_info.peb_base_address == nullptr) {
        error = MakeError(ErrorCode::IoError, "対象プロセスのPEBを取得できません", process_status);
        return false;
    }
    if (!AddExcludedRange(excluded, reinterpret_cast<ULONG_PTR>(process_info.peb_base_address), page_size, "PEB")) {
        error = MakeError(ErrorCode::InvalidArgument, "PEBの除外範囲を計算できません");
        return false;
    }
    (void)AddExcludedRange(excluded, static_cast<ULONG_PTR>(0x7FFE0000U), page_size, "KUSER_SHARED_DATA");

    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (snapshot == INVALID_HANDLE_VALUE) {
        error = MakeError(ErrorCode::IoError, "対象スレッド一覧を取得できません", LastErrorCode());
        return false;
    }
    THREADENTRY32 entry{};
    entry.dwSize = sizeof(entry);
    BOOL has_entry = Thread32First(snapshot, &entry);
    if (!has_entry && GetLastError() != ERROR_NO_MORE_FILES) {
        const DWORD code = GetLastError();
        CloseHandle(snapshot);
        error = MakeError(ErrorCode::IoError, "対象スレッド一覧の読み取りに失敗しました", code);
        return false;
    }
    while (has_entry) {
        if (entry.th32OwnerProcessID == process_id) {
            HANDLE thread = OpenThread(THREAD_QUERY_INFORMATION, FALSE, entry.th32ThreadID);
            if (thread == nullptr) {
                const DWORD code = GetLastError();
                CloseHandle(snapshot);
                error = MakeError(ErrorCode::IoError, "対象スレッドを照会できません", code);
                return false;
            }
            ThreadBasicInformationCompat thread_info{};
            const LONG status = query_thread(thread, 0, &thread_info,
                static_cast<ULONG>(sizeof(thread_info)), nullptr);
            CloseHandle(thread);
            if (status < 0 || thread_info.teb_base_address == nullptr) {
                CloseHandle(snapshot);
                error = MakeError(ErrorCode::IoError, "対象スレッドのTEBを取得できません", status);
                return false;
            }
            ThreadLayout layout{};
            layout.id = entry.th32ThreadID;
            layout.teb = reinterpret_cast<ULONG_PTR>(thread_info.teb_base_address);
            if (!AddExcludedRange(excluded, layout.teb, page_size, "TEB")) {
                CloseHandle(snapshot);
                error = MakeError(ErrorCode::InvalidArgument, "TEBの除外範囲を計算できません");
                return false;
            }
            NT_TIB tib{};
            SIZE_T bytes_read = 0;
            if (!ReadProcessMemory(process, thread_info.teb_base_address, &tib, sizeof(tib), &bytes_read) ||
                bytes_read != sizeof(tib)) {
                const DWORD code = GetLastError();
                CloseHandle(snapshot);
                error = MakeError(ErrorCode::IoError, "対象スレッドのスタック範囲を取得できません", code);
                return false;
            }
            layout.stack_base = reinterpret_cast<ULONG_PTR>(tib.StackBase);
            layout.stack_limit = reinterpret_cast<ULONG_PTR>(tib.StackLimit);
            threads.push_back(layout);
        }
        has_entry = Thread32Next(snapshot, &entry);
        if (!has_entry && GetLastError() != ERROR_NO_MORE_FILES) {
            const DWORD code = GetLastError();
            CloseHandle(snapshot);
            error = MakeError(ErrorCode::IoError, "対象スレッド一覧の走査に失敗しました", code);
            return false;
        }
    }
    CloseHandle(snapshot);
    if (threads.empty()) {
        error = MakeError(ErrorCode::InvalidArgument, "対象プロセスのスレッドを確認できません");
        return false;
    }
    return true;
}

std::string BuildMetadata(const MemorySnapshotSummary& summary,
                          const std::vector<ExcludedRange>& excluded,
                          const std::vector<ThreadLayout>& threads,
                          const std::vector<RegionRecord>& regions) {
    std::ostringstream out;
    out << "{\n"
        << "  \"format\":\"sbxstate-memory-capture\",\n"
        << "  \"format_version\":1,\n"
        << "  \"captured_utc\":\"" << UtcNow() << "\",\n"
        << "  \"process_id\":" << summary.process_id << ",\n"
        << "  \"architecture\":\"" << summary.architecture << "\",\n"
        << "  \"capture_scope\":\"committed MEM_PRIVATE bytes; metadata-only classification for MEM_PRIVATE reserve, MEM_IMAGE, and MEM_MAPPED\",\n"
        << "  \"capture_complete\":" << (summary.capture_complete ? "true" : "false") << ",\n"
        << "  \"restore_ready\":false,\n"
        << "  \"thread_contexts_saved\":false,\n"
        << "  \"handles_saved\":false,\n"
        << "  \"modules_saved\":false,\n"
        << "  \"summary\":{\"regions_scanned\":" << summary.regions_scanned
        << ",\"regions_recorded\":" << regions.size()
        << ",\"private_regions\":" << summary.private_regions
        << ",\"private_committed_bytes\":" << summary.private_committed_bytes
        << ",\"bytes_saved\":" << summary.bytes_saved
        << ",\"bytes_skipped\":" << summary.bytes_skipped
        << ",\"system_bytes_excluded\":" << summary.system_bytes_excluded << "},\n"
        << "  \"excluded_system_ranges\":[";
    for (std::size_t i = 0; i < excluded.size(); ++i) {
        if (i != 0) out << ',';
        out << "{\"base\":\"" << HexAddress(excluded[i].base) << "\",\"size\":"
            << excluded[i].size << ",\"kind\":\"" << excluded[i].kind << "\"}";
    }
    out << "],\n  \"threads\":[";
    for (std::size_t i = 0; i < threads.size(); ++i) {
        if (i != 0) out << ',';
        out << "{\"thread_id\":" << threads[i].id << ",\"teb\":\""
            << HexAddress(threads[i].teb) << "\",\"stack_base\":\""
            << HexAddress(threads[i].stack_base) << "\",\"stack_limit\":\""
            << HexAddress(threads[i].stack_limit) << "\"}";
    }
    out << "],\n  \"regions\":[";
    for (std::size_t i = 0; i < regions.size(); ++i) {
        if (i != 0) out << ',';
        const auto& region = regions[i];
        out << "{\"base\":\"" << HexAddress(region.base)
            << "\",\"allocation_base\":\"" << HexAddress(region.allocation_base)
            << "\",\"size\":" << region.size << ",\"type\":\"" << MemoryTypeName(region.type)
            << "\",\"state\":\"" << MemoryStateName(region.state)
            << "\",\"protect\":" << region.protect
            << ",\"allocation_protect\":" << region.allocation_protect
            << ",\"capture_policy\":\"" << region.capture_policy
            << "\",\"file\":\"" << region.file
            << "\",\"saved_bytes\":" << region.saved_bytes
            << ",\"skipped_bytes\":" << region.skipped_bytes
            << ",\"excluded_bytes\":" << region.excluded_bytes
            << ",\"unreadable_ranges\":[";
        for (std::size_t range_index = 0; range_index < region.unreadable_ranges.size(); ++range_index) {
            if (range_index != 0) out << ',';
            const ByteRange& range = region.unreadable_ranges[range_index];
            out << "{\"offset\":" << range.offset << ",\"size\":" << range.size << "}";
        }
        out << "]}";
    }
    out << "]\n}\n";
    return out.str();
}

} // namespace

Result<MemorySnapshotSummary> CaptureProcessMemorySnapshot(
    HANDLE process, const std::string& destination_directory,
    const MemorySnapshotOptions& options) {
    if (process == nullptr || process == INVALID_HANDLE_VALUE || destination_directory.empty()) {
        return Result<MemorySnapshotSummary>::Failure(MakeError(ErrorCode::InvalidArgument, "processと新規保存先を指定してください"));
    }
    if (options.max_committed_private_bytes == 0 || options.max_regions == 0 ||
        options.max_regions_scanned == 0) {
        return Result<MemorySnapshotSummary>::Failure(MakeError(ErrorCode::InvalidArgument, "メモリ取得上限が不正です"));
    }
    const DWORD process_id = GetProcessId(process);
    if (process_id == 0) {
        return Result<MemorySnapshotSummary>::Failure(MakeError(ErrorCode::InvalidArgument, "有効なプロセスハンドルが必要です", LastErrorCode()));
    }
    if (process_id == GetCurrentProcessId()) {
        return Result<MemorySnapshotSummary>::Failure(MakeError(ErrorCode::InvalidArgument, "取得Agent自身のプロセスは停止できません"));
    }

    MemorySnapshotSummary summary{};
    summary.process_id = process_id;
    ErrorInfo architecture_error{};
    if (!GetArchitecture(process, summary.architecture, architecture_error))
        return Result<MemorySnapshotSummary>::Failure(std::move(architecture_error));

    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    const auto suspend = reinterpret_cast<NtSuspendProcessFn>(
        ntdll == nullptr ? nullptr : GetProcAddress(ntdll, "NtSuspendProcess"));
    const auto resume = reinterpret_cast<NtResumeProcessFn>(
        ntdll == nullptr ? nullptr : GetProcAddress(ntdll, "NtResumeProcess"));
    if (suspend == nullptr || resume == nullptr) {
        return Result<MemorySnapshotSummary>::Failure(MakeError(ErrorCode::IoError, "NtSuspendProcess/NtResumeProcessを解決できません", LastErrorCode()));
    }
    const LONG suspend_status = suspend(process);
    if (suspend_status < 0) {
        return Result<MemorySnapshotSummary>::Failure(MakeError(ErrorCode::IoError, "対象プロセスを停止できません", suspend_status));
    }
    ProcessSuspension suspension(process, resume);
    (void)suspension.Activate();
    const auto resume_with_error = [&suspension]() {
        const LONG status = suspension.Resume();
        return status < 0 ? "; target resume failed (NTSTATUS=" + std::to_string(status) + ")" : std::string{};
    };

    SYSTEM_INFO system{};
    GetSystemInfo(&system);
    if (system.dwPageSize == 0 || system.lpMaximumApplicationAddress == nullptr) {
        const std::string message = "Windowsのアドレス範囲を取得できません" + resume_with_error();
        return Result<MemorySnapshotSummary>::Failure(MakeError(ErrorCode::IoError, message));
    }
    std::vector<ExcludedRange> excluded;
    std::vector<ThreadLayout> threads;
    ErrorInfo query_error{};
    if (!QueryTargetLayouts(process, process_id, system.dwPageSize, excluded, threads, query_error)) {
        query_error.message += resume_with_error();
        return Result<MemorySnapshotSummary>::Failure(std::move(query_error));
    }

    const fs::path destination = fs::u8path(destination_directory);
    std::error_code ec;
    if (fs::exists(destination, ec) || ec) {
        const std::string message = "メモリ保存先は既に存在するか確認できません" + resume_with_error();
        return Result<MemorySnapshotSummary>::Failure(MakeError(ErrorCode::DestinationExists, message, ec.value()));
    }
    const fs::path parent = destination.parent_path().empty() ? fs::current_path() : destination.parent_path();
    if (!fs::exists(parent, ec) || ec || !fs::is_directory(parent, ec) || IsReparsePoint(parent)) {
        const std::string message = "保存先の親はreparse pointでない既存ディレクトリが必要です" + resume_with_error();
        return Result<MemorySnapshotSummary>::Failure(MakeError(ErrorCode::InvalidArgument, message, ec.value()));
    }

    fs::path staging;
    bool staged = false;
    for (unsigned attempt = 0; attempt < 32; ++attempt) {
        staging = destination;
        staging += L".sbxstate-tmp-" + std::to_wstring(process_id) + L"-" + std::to_wstring(GetTickCount64()) + L"-" + std::to_wstring(attempt);
        if (CreateOwnerProtectedDirectory(staging, ec)) { staged = true; break; }
        if (ec != std::errc::file_exists) break;
    }
    if (!staged) {
        const std::string message = "保護された一時保存先を作成できません: " + ec.message() + resume_with_error();
        return Result<MemorySnapshotSummary>::Failure(MakeError(ErrorCode::IoError, message, ec.value()));
    }
    TemporaryDirectoryCleanup staging_cleanup(staging);
    const fs::path regions_directory = staging / L"regions";
    if (!fs::create_directory(regions_directory, ec) || ec) {
        const int creation_error = ec.value();
        const std::string resume_error = resume_with_error();
        fs::remove_all(staging, ec);
        return Result<MemorySnapshotSummary>::Failure(MakeError(ErrorCode::IoError, "region保存用ディレクトリを作成できません" + resume_error, creation_error));
    }

    std::vector<RegionRecord> regions;
    std::vector<std::uint8_t> page(system.dwPageSize, 0);
    const ULONG_PTR minimum = reinterpret_cast<ULONG_PTR>(system.lpMinimumApplicationAddress);
    const ULONG_PTR maximum = reinterpret_cast<ULONG_PTR>(system.lpMaximumApplicationAddress);
    ULONG_PTR address = minimum;
    while (address <= maximum) {
        MEMORY_BASIC_INFORMATION info{};
        const SIZE_T queried = VirtualQueryEx(process, reinterpret_cast<LPCVOID>(address), &info, sizeof(info));
        if (queried != sizeof(info)) {
            const DWORD code = GetLastError();
            const std::string resume_error = resume_with_error();
            fs::remove_all(staging, ec);
            return Result<MemorySnapshotSummary>::Failure(MakeError(ErrorCode::IoError, "対象アドレス空間の列挙に失敗しました" + resume_error, code));
        }
        ++summary.regions_scanned;
        if (summary.regions_scanned > options.max_regions_scanned) {
            const std::string resume_error = resume_with_error();
            fs::remove_all(staging, ec);
            return Result<MemorySnapshotSummary>::Failure(MakeError(
                ErrorCode::LimitExceeded,
                "アドレス空間の走査領域数が設定上限を超えました。保存は破棄しました" + resume_error));
        }
        const ULONG_PTR base = reinterpret_cast<ULONG_PTR>(info.BaseAddress);
        if (info.RegionSize == 0 || base > std::numeric_limits<ULONG_PTR>::max() - info.RegionSize) {
            const std::string resume_error = resume_with_error();
            fs::remove_all(staging, ec);
            return Result<MemorySnapshotSummary>::Failure(MakeError(ErrorCode::InvalidArchive, "Windowsが不正なメモリ領域サイズを返しました" + resume_error));
        }
        const ULONG_PTR next = base + info.RegionSize;
        const bool supported_type = info.Type == MEM_PRIVATE || info.Type == MEM_IMAGE || info.Type == MEM_MAPPED;
        if (info.State != MEM_FREE && supported_type) {
            const bool capture_private = info.State == MEM_COMMIT && info.Type == MEM_PRIVATE;
            if (regions.size() >= options.max_regions) {
                const std::string resume_error = resume_with_error();
                fs::remove_all(staging, ec);
                return Result<MemorySnapshotSummary>::Failure(MakeError(
                    ErrorCode::LimitExceeded, "記録するメモリ領域数が設定上限を超えました。保存は破棄しました" + resume_error));
            }
            if (capture_private && (info.RegionSize > options.max_committed_private_bytes ||
                summary.private_committed_bytes > options.max_committed_private_bytes - info.RegionSize)) {
                const std::string resume_error = resume_with_error();
                fs::remove_all(staging, ec);
                return Result<MemorySnapshotSummary>::Failure(MakeError(ErrorCode::LimitExceeded,
                    "コミット済みMEM_PRIVATEが設定上限を超えました。保存は破棄しました" + resume_error));
            }
            RegionRecord record{};
            record.base = base;
            record.allocation_base = reinterpret_cast<ULONG_PTR>(info.AllocationBase);
            record.size = static_cast<std::uint64_t>(info.RegionSize);
            record.state = info.State;
            record.type = info.Type;
            record.protect = info.Protect;
            record.allocation_protect = info.AllocationProtect;
            record.capture_policy = CapturePolicyName(info.State, info.Type);
            if (capture_private) {
                std::ostringstream filename;
                filename << "regions/region-" << std::setfill('0') << std::setw(6) << summary.private_regions << ".bin";
                record.file = filename.str();
                std::ofstream data(staging / fs::u8path(record.file), std::ios::binary | std::ios::trunc);
                if (!data) {
                    const std::string resume_error = resume_with_error();
                    fs::remove_all(staging, ec);
                    return Result<MemorySnapshotSummary>::Failure(MakeError(ErrorCode::IoError, "メモリ領域ファイルを作成できません" + resume_error));
                }
                std::uint64_t offset = 0;
                const DWORD base_protect = info.Protect & 0xffU;
                const bool inaccessible = (info.Protect & PAGE_GUARD) != 0 || base_protect == PAGE_NOACCESS;
                while (offset < record.size) {
                    const DWORD amount = static_cast<DWORD>(std::min<std::uint64_t>(system.dwPageSize, record.size - offset));
                    const ULONG_PTR page_address = base + static_cast<ULONG_PTR>(offset);
                    const bool excluded_page = IsExcludedPage(page_address, excluded);
                    std::size_t readable = 0;
                    std::fill(page.begin(), page.end(), 0);
                    if (excluded_page) {
                        record.excluded_bytes += amount;
                        summary.system_bytes_excluded += amount;
                    } else if (inaccessible) {
                        record.skipped_bytes += amount;
                        summary.bytes_skipped += amount;
                        AddUnreadableRange(record, offset, amount);
                    } else {
                        SIZE_T read = 0;
                        const BOOL ok = ReadProcessMemory(process, reinterpret_cast<LPCVOID>(page_address),
                                                          page.data(), amount, &read);
                        readable = static_cast<std::size_t>(std::min<SIZE_T>(read, amount));
                        if (!ok || readable != amount) {
                            record.skipped_bytes += amount - readable;
                            summary.bytes_skipped += amount - readable;
                            AddUnreadableRange(record, offset + readable, amount - readable);
                            if (readable == 0) SetLastError(ERROR_SUCCESS);
                        }
                        record.saved_bytes += readable;
                        summary.bytes_saved += readable;
                        if (readable < amount) std::fill(page.begin() + static_cast<std::ptrdiff_t>(readable),
                                                         page.begin() + amount, 0);
                    }
                    data.write(reinterpret_cast<const char*>(page.data()), static_cast<std::streamsize>(amount));
                    if (!data) {
                        data.close();
                        const std::string resume_error = resume_with_error();
                        fs::remove_all(staging, ec);
                        return Result<MemorySnapshotSummary>::Failure(MakeError(ErrorCode::IoError, "取得したメモリページを書き込めません" + resume_error));
                    }
                    offset += amount;
                }
                data.flush();
                if (!data) {
                    data.close();
                    const std::string resume_error = resume_with_error();
                    fs::remove_all(staging, ec);
                    return Result<MemorySnapshotSummary>::Failure(MakeError(ErrorCode::IoError, "メモリ領域ファイルをflushできません" + resume_error));
                }
                data.close();
                if (!data) {
                    const std::string resume_error = resume_with_error();
                    fs::remove_all(staging, ec);
                    return Result<MemorySnapshotSummary>::Failure(MakeError(ErrorCode::IoError, "メモリ領域ファイルをcloseできません" + resume_error));
                }
                ++summary.private_regions;
                summary.private_committed_bytes += info.RegionSize;
            }
            regions.push_back(std::move(record));
        }
        if (next <= address || next > maximum) break;
        address = next;
    }
    if (summary.private_regions == 0) {
        const std::string resume_error = resume_with_error();
        fs::remove_all(staging, ec);
        return Result<MemorySnapshotSummary>::Failure(MakeError(ErrorCode::InvalidArgument, "取得可能なコミット済みMEM_PRIVATE領域がありません" + resume_error));
    }

    summary.capture_complete = summary.bytes_skipped == 0;
    summary.restore_ready = false;
    const LONG resume_status = suspension.Resume();
    if (resume_status < 0) {
        fs::remove_all(staging, ec);
        return Result<MemorySnapshotSummary>::Failure(MakeError(ErrorCode::IoError,
            "メモリ取得後に対象プロセスを再開できませんでした。停止状態が残っている可能性があります", resume_status));
    }

    const std::string metadata = BuildMetadata(summary, excluded, threads, regions);
    std::ofstream metadata_file(staging / L"regions.json", std::ios::binary | std::ios::trunc);
    if (!metadata_file) {
        fs::remove_all(staging, ec);
        return Result<MemorySnapshotSummary>::Failure(MakeError(ErrorCode::IoError, "regions.jsonを作成できません"));
    }
    metadata_file.write(metadata.data(), static_cast<std::streamsize>(metadata.size()));
    metadata_file.flush();
    if (!metadata_file) {
        metadata_file.close();
        fs::remove_all(staging, ec);
        return Result<MemorySnapshotSummary>::Failure(MakeError(ErrorCode::IoError, "regions.jsonを書き込めません"));
    }
    metadata_file.close();
    if (!metadata_file) {
        fs::remove_all(staging, ec);
        return Result<MemorySnapshotSummary>::Failure(MakeError(ErrorCode::IoError, "regions.jsonをcloseできません"));
    }

    if (!MoveFileExW(staging.c_str(), destination.c_str(), MOVEFILE_WRITE_THROUGH)) {
        const DWORD code = GetLastError();
        fs::remove_all(staging, ec);
        return Result<MemorySnapshotSummary>::Failure(MakeError(ErrorCode::IoError, "完成したメモリ取得を原子的に公開できません", code));
    }
    return Result<MemorySnapshotSummary>::Success(summary);
}

} // namespace sbxstate

#endif // _WIN32
