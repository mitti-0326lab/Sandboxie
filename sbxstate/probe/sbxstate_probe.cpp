#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <winternl.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

namespace fs = std::filesystem;

namespace {

constexpr char kMarker[] = "SBXSTATE_PROBE_TARGET_MEMORY_MARKER_81B4D2";
constexpr std::size_t kChildAllocationSize = 4096;
constexpr std::size_t kProbeWriteOffset = 256;
constexpr std::uint32_t kStatusInfoLengthMismatch = 0xC0000004U;
constexpr ULONG kSystemExtendedHandleInformation = 64;

using NtSuspendProcessFn = LONG(NTAPI*)(HANDLE);
using NtResumeProcessFn = LONG(NTAPI*)(HANDLE);
using NtQueryVirtualMemoryFn = LONG(NTAPI*)(HANDLE, PVOID, ULONG, PVOID, SIZE_T, PSIZE_T);
using NtQuerySystemInformationFn = LONG(NTAPI*)(ULONG, PVOID, ULONG, PULONG);

struct OpenResult {
    HANDLE handle{nullptr};
    DWORD access{0};
    DWORD error{0};
    bool attempted{false};
    bool opened{false};
    bool Ok() const noexcept { return opened; }
};

struct ApiResult {
    bool attempted{false};
    bool success{false};
    DWORD win32_error{0};
    DWORD validation_error{0};
    DWORD resolution_error{0};
    DWORD prerequisite_error{0};
    std::uint32_t ntstatus{0};
};

struct ProbeResults {
    DWORD child_pid{0};
    bool child_launched{false};
    bool child_ready{false};
    bool child_exited_before_ready{false};
    bool child_exit_code_available{false};
    DWORD child_exit_code{0};
    DWORD child_setup_error{0};
    bool child_cleanup_attempted{false};
    bool child_cleanup_success{false};
    DWORD child_termination_attempt_error{0};
    DWORD child_cleanup_error{0};
    bool work_directory_cleanup_attempted{false};
    bool work_directory_cleanup_success{false};
    bool work_directory_preserved{false};
    int work_directory_cleanup_error{0};
    std::uintptr_t remote_memory{0};
    std::uintptr_t remote_event{0};
    OpenResult combined;
    OpenResult query;
    OpenResult read;
    OpenResult write;
    OpenResult duplicate;
    OpenResult suspend;
    OpenResult create_thread;
    ApiResult read_memory;
    ApiResult child_memory_allocation;
    ApiResult write_memory_backup;
    ApiResult write_memory;
    ApiResult restore_memory;
    ApiResult query_virtual_memory;
    ApiResult query_system_information;
    ApiResult duplicate_handle;
    ApiResult suspend_process;
    ApiResult resume_process;
    ApiResult resume_retry_process;
};

std::uint64_t Tick() {
    return static_cast<std::uint64_t>(GetTickCount64());
}

std::wstring QuoteArgument(const std::wstring& argument) {
    std::wstring result = L"\"";
    std::size_t backslashes = 0;
    for (const wchar_t character : argument) {
        if (character == L'\\') {
            ++backslashes;
        } else if (character == L'"') {
            result.append(backslashes * 2 + 1, L'\\');
            result.push_back(character);
            backslashes = 0;
        } else {
            result.append(backslashes, L'\\');
            backslashes = 0;
            result.push_back(character);
        }
    }
    result.append(backslashes * 2, L'\\');
    result.push_back(L'"');
    return result;
}

bool WriteAtomicText(const fs::path& destination, const std::string& text, DWORD& error) {
    fs::path temporary = destination;
    temporary += L".tmp-" + std::to_wstring(GetCurrentProcessId()) + L"-" + std::to_wstring(Tick());
    HANDLE file = CreateFileW(temporary.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW,
                              FILE_ATTRIBUTE_NORMAL | FILE_FLAG_WRITE_THROUGH, nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        error = GetLastError();
        return false;
    }
    std::size_t offset = 0;
    bool ok = true;
    while (offset < text.size()) {
        const DWORD requested = static_cast<DWORD>(std::min<std::size_t>(
            text.size() - offset, static_cast<std::size_t>(MAXDWORD)));
        DWORD written = 0;
        const BOOL write_ok = WriteFile(file, text.data() + offset, requested, &written, nullptr);
        if (write_ok == FALSE || written == 0) {
            error = write_ok == FALSE ? GetLastError() : ERROR_WRITE_FAULT;
            ok = false;
            break;
        }
        offset += written;
    }
    if (ok && !FlushFileBuffers(file)) {
        error = GetLastError();
        ok = false;
    }
    if (!CloseHandle(file) && ok) {
        error = GetLastError();
        ok = false;
    }
    if (ok && !MoveFileExW(temporary.c_str(), destination.c_str(),
                            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        error = GetLastError();
        ok = false;
    }
    if (!ok) DeleteFileW(temporary.c_str());
    else error = ERROR_SUCCESS;
    return ok;
}

fs::path GetTemporaryDirectory(DWORD& error) {
    std::vector<wchar_t> buffer(32768, L'\0');
    const DWORD length = GetTempPathW(static_cast<DWORD>(buffer.size()), buffer.data());
    if (length == 0) {
        error = GetLastError();
        return {};
    }
    if (length >= buffer.size()) {
        error = ERROR_INSUFFICIENT_BUFFER;
        return {};
    }
    error = ERROR_SUCCESS;
    return fs::path(std::wstring(buffer.data(), length));
}

fs::path GetExecutablePath(DWORD& error) {
    std::vector<wchar_t> buffer(32768, L'\0');
    const DWORD length = GetModuleFileNameW(nullptr, buffer.data(), static_cast<DWORD>(buffer.size()));
    if (length == 0) {
        error = GetLastError();
        return {};
    }
    if (length >= buffer.size()) {
        error = ERROR_INSUFFICIENT_BUFFER;
        return {};
    }
    error = ERROR_SUCCESS;
    return fs::path(std::wstring(buffer.data(), length));
}

bool TryCreateWorkDirectory(const fs::path& temp, fs::path& result, DWORD& error) {
    for (unsigned attempt = 0; attempt < 32; ++attempt) {
        result = temp / (L"SbxStateProbe-" + std::to_wstring(GetCurrentProcessId()) +
                         L"-" + std::to_wstring(Tick()) + L"-" + std::to_wstring(attempt));
        if (CreateDirectoryW(result.c_str(), nullptr)) {
            error = ERROR_SUCCESS;
            return true;
        }
        error = GetLastError();
        if (error != ERROR_ALREADY_EXISTS && error != ERROR_FILE_EXISTS) return false;
    }
    error = ERROR_ALREADY_EXISTS;
    return false;
}

bool ParseHexLine(std::istream& input, std::uintptr_t& value) {
    std::string line;
    line.reserve(sizeof(std::uintptr_t) * 2);
    bool newline_seen = false;
    char character = '\0';
    while (input.get(character)) {
        if (character == '\n') {
            newline_seen = true;
            break;
        }
        const bool digit = character >= '0' && character <= '9';
        const bool lower_hex = character >= 'a' && character <= 'f';
        const bool upper_hex = character >= 'A' && character <= 'F';
        if ((!digit && !lower_hex && !upper_hex) || line.size() >= sizeof(std::uintptr_t) * 2) return false;
        line.push_back(character);
    }
    if (!newline_seen || line.empty()) return false;
    try {
        std::size_t consumed = 0;
        const auto parsed = std::stoull(line, &consumed, 16);
        if (consumed != line.size() || parsed > static_cast<unsigned long long>(UINTPTR_MAX)) return false;
        value = static_cast<std::uintptr_t>(parsed);
        return true;
    } catch (...) {
        return false;
    }
}

int RunChild(const fs::path& work_directory) {
    void* memory = VirtualAlloc(nullptr, kChildAllocationSize, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (memory == nullptr) return 10;
    HANDLE event = CreateEventW(nullptr, FALSE, FALSE, nullptr);
    if (event == nullptr) {
        VirtualFree(memory, 0, MEM_RELEASE);
        return 11;
    }
    std::memcpy(memory, kMarker, sizeof(kMarker));

    std::ostringstream report;
    report << std::hex << reinterpret_cast<std::uintptr_t>(memory) << '\n'
           << reinterpret_cast<std::uintptr_t>(event) << '\n';
    DWORD write_error = ERROR_SUCCESS;
    const fs::path ready_file = work_directory / L"child-ready.txt";
    if (!WriteAtomicText(ready_file, report.str(), write_error)) {
        CloseHandle(event);
        VirtualFree(memory, 0, MEM_RELEASE);
        return 12;
    }

    const fs::path stop_file = work_directory / L"stop-child.txt";
    const auto deadline = GetTickCount64() + 120000;
    while (GetTickCount64() < deadline) {
        std::error_code ec;
        if (fs::exists(stop_file, ec) && !ec) break;
        Sleep(100);
    }
    CloseHandle(event);
    VirtualFree(memory, 0, MEM_RELEASE);
    return 0;
}

OpenResult OpenTarget(DWORD process_id, DWORD access) {
    OpenResult result;
    result.access = access;
    result.attempted = true;
    result.handle = OpenProcess(access, FALSE, process_id);
    result.opened = result.handle != nullptr;
    result.error = result.handle == nullptr ? GetLastError() : ERROR_SUCCESS;
    return result;
}

DWORD NtdllResolutionError(HMODULE ntdll) {
    return ntdll == nullptr ? ERROR_MOD_NOT_FOUND : ERROR_PROC_NOT_FOUND;
}

void CloseOpenResult(OpenResult& result) {
    if (result.handle != nullptr) {
        CloseHandle(result.handle);
        result.handle = nullptr;
    }
}

ApiResult ValidateChildAllocation(HANDLE process, std::uintptr_t base) {
    ApiResult result;
    result.attempted = true;
    if (base == 0 || base > UINTPTR_MAX - kChildAllocationSize) {
        result.validation_error = ERROR_INVALID_ADDRESS;
        return result;
    }

    MEMORY_BASIC_INFORMATION info{};
    const SIZE_T returned = VirtualQueryEx(process, reinterpret_cast<LPCVOID>(base), &info, sizeof(info));
    if (returned == 0) {
        result.win32_error = GetLastError();
        return result;
    }
    if (returned < sizeof(info)) {
        result.validation_error = ERROR_INVALID_DATA;
        return result;
    }

    const std::uintptr_t region_base = reinterpret_cast<std::uintptr_t>(info.BaseAddress);
    const std::uintptr_t region_size = static_cast<std::uintptr_t>(info.RegionSize);
    const std::uintptr_t allocation_end = base + kChildAllocationSize;
    const DWORD base_protection = info.Protect & 0xFFU;
    const bool first_region_valid = info.State == MEM_COMMIT && info.Type == MEM_PRIVATE &&
                                    info.AllocationBase == reinterpret_cast<PVOID>(base) &&
                                    region_base == base && region_size == kChildAllocationSize &&
                                    base_protection == PAGE_READWRITE && (info.Protect & PAGE_GUARD) == 0;
    if (!first_region_valid) {
        result.validation_error = ERROR_INVALID_DATA;
        return result;
    }

    MEMORY_BASIC_INFORMATION next_info{};
    const SIZE_T next_returned = VirtualQueryEx(process, reinterpret_cast<LPCVOID>(allocation_end),
                                                &next_info, sizeof(next_info));
    if (next_returned == 0) {
        result.win32_error = GetLastError();
        return result;
    }
    if (next_returned < sizeof(next_info) ||
        next_info.AllocationBase == reinterpret_cast<PVOID>(base)) {
        result.validation_error = ERROR_INVALID_DATA;
        return result;
    }
    result.success = true;
    return result;
}

void ProbeTarget(ProbeResults& result) {
    if (result.child_pid == 0) return;
    const DWORD combined_access = PROCESS_QUERY_INFORMATION | PROCESS_VM_READ | PROCESS_VM_WRITE |
                                  PROCESS_VM_OPERATION | PROCESS_DUP_HANDLE | PROCESS_SUSPEND_RESUME |
                                  PROCESS_CREATE_THREAD;
    result.combined = OpenTarget(result.child_pid, combined_access);
    result.query = OpenTarget(result.child_pid, PROCESS_QUERY_INFORMATION);
    result.read = OpenTarget(result.child_pid, PROCESS_QUERY_INFORMATION | PROCESS_VM_READ);
    result.write = OpenTarget(result.child_pid, PROCESS_VM_WRITE | PROCESS_VM_OPERATION);
    result.duplicate = OpenTarget(result.child_pid, PROCESS_DUP_HANDLE);
    result.suspend = OpenTarget(result.child_pid, PROCESS_SUSPEND_RESUME);
    result.create_thread = OpenTarget(result.child_pid, PROCESS_CREATE_THREAD);

    if (result.child_ready && result.query.Ok() && result.remote_memory != 0)
        result.child_memory_allocation = ValidateChildAllocation(result.query.handle, result.remote_memory);

    if (result.child_ready && result.child_memory_allocation.success && result.read.Ok()) {
        result.read_memory.attempted = true;
        std::array<char, sizeof(kMarker)> bytes{};
        SIZE_T bytes_read = 0;
        const BOOL read_ok = ReadProcessMemory(result.read.handle,
            reinterpret_cast<LPCVOID>(result.remote_memory), bytes.data(), bytes.size(), &bytes_read);
        const bool data_matches = bytes_read == bytes.size() &&
                                  std::memcmp(bytes.data(), kMarker, sizeof(kMarker)) == 0;
        result.read_memory.success = read_ok != FALSE && data_matches;
        if (read_ok == FALSE) result.read_memory.win32_error = GetLastError();
        else if (bytes_read != bytes.size()) result.read_memory.validation_error = ERROR_PARTIAL_COPY;
        else if (!data_matches) result.read_memory.validation_error = ERROR_INVALID_DATA;
    }

    if (result.child_ready && result.child_memory_allocation.success && result.read_memory.success &&
        result.read.Ok() && result.write.Ok()) {
        char original = 0;
        SIZE_T backup_bytes = 0;
        result.write_memory_backup.attempted = true;
        const BOOL backup_ok = ReadProcessMemory(result.read.handle,
            reinterpret_cast<LPCVOID>(result.remote_memory + kProbeWriteOffset),
            &original, sizeof(original), &backup_bytes);
        result.write_memory_backup.success = backup_ok != FALSE && backup_bytes == sizeof(original);
        if (backup_ok == FALSE) result.write_memory_backup.win32_error = GetLastError();
        else if (backup_bytes != sizeof(original)) result.write_memory_backup.validation_error = ERROR_PARTIAL_COPY;

        if (result.write_memory_backup.success) {
            const char probe = static_cast<char>(0x5A);
            SIZE_T bytes_written = 0;
            result.write_memory.attempted = true;
            const BOOL write_ok = WriteProcessMemory(result.write.handle,
                reinterpret_cast<LPVOID>(result.remote_memory + kProbeWriteOffset),
                &probe, sizeof(probe), &bytes_written);
            result.write_memory.success = write_ok != FALSE && bytes_written == sizeof(probe);
            if (write_ok == FALSE) result.write_memory.win32_error = GetLastError();
            else if (bytes_written != sizeof(probe)) result.write_memory.validation_error = ERROR_PARTIAL_COPY;

            result.restore_memory.attempted = true;
            SIZE_T restored = 0;
            const BOOL restore_ok = WriteProcessMemory(result.write.handle,
                reinterpret_cast<LPVOID>(result.remote_memory + kProbeWriteOffset),
                &original, sizeof(original), &restored);
            result.restore_memory.success = restore_ok != FALSE && restored == sizeof(original);
            if (restore_ok == FALSE) result.restore_memory.win32_error = GetLastError();
            else if (restored != sizeof(original)) result.restore_memory.validation_error = ERROR_PARTIAL_COPY;
        }
    }

    if (result.query.Ok() && result.child_ready && result.remote_memory != 0) {
        MEMORY_BASIC_INFORMATION info{};
        SIZE_T returned = 0;
        const HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
        const auto query = reinterpret_cast<NtQueryVirtualMemoryFn>(
            ntdll == nullptr ? nullptr : GetProcAddress(ntdll, "NtQueryVirtualMemory"));
        if (query == nullptr) {
            result.query_virtual_memory.resolution_error = NtdllResolutionError(ntdll);
        } else {
            result.query_virtual_memory.attempted = true;
            const LONG status = query(result.query.handle, reinterpret_cast<PVOID>(result.remote_memory), 0,
                                      &info, sizeof(info), &returned);
            result.query_virtual_memory.ntstatus = static_cast<std::uint32_t>(status);
            if (status >= 0 && (returned < sizeof(info) || info.State != MEM_COMMIT || info.Type != MEM_PRIVATE))
                result.query_virtual_memory.validation_error = ERROR_INVALID_DATA;
            result.query_virtual_memory.success = status >= 0 &&
                result.query_virtual_memory.validation_error == ERROR_SUCCESS;
        }
    }

    if (result.duplicate.Ok() && result.child_ready && result.remote_event != 0) {
        result.duplicate_handle.attempted = true;
        HANDLE duplicate = nullptr;
        const BOOL duplicated = DuplicateHandle(result.duplicate.handle,
            reinterpret_cast<HANDLE>(result.remote_event), GetCurrentProcess(), &duplicate,
            0, FALSE, DUPLICATE_SAME_ACCESS);
        result.duplicate_handle.success = duplicated != FALSE;
        result.duplicate_handle.win32_error = result.duplicate_handle.success ? ERROR_SUCCESS : GetLastError();
        if (duplicate != nullptr) CloseHandle(duplicate);
    }

    if (result.suspend.Ok()) {
        const HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
        const auto suspend = reinterpret_cast<NtSuspendProcessFn>(
            ntdll == nullptr ? nullptr : GetProcAddress(ntdll, "NtSuspendProcess"));
        const auto resume = reinterpret_cast<NtResumeProcessFn>(
            ntdll == nullptr ? nullptr : GetProcAddress(ntdll, "NtResumeProcess"));
        const DWORD resolution_error = NtdllResolutionError(ntdll);
        if (suspend == nullptr) result.suspend_process.resolution_error = resolution_error;
        if (resume == nullptr) result.resume_process.resolution_error = resolution_error;
        if (suspend != nullptr && resume != nullptr) {
            result.suspend_process.attempted = true;
            const LONG suspend_status = suspend(result.suspend.handle);
            result.suspend_process.ntstatus = static_cast<std::uint32_t>(suspend_status);
            result.suspend_process.success = suspend_status >= 0;
            if (result.suspend_process.success) {
                result.resume_process.attempted = true;
                const LONG resume_status = resume(result.suspend.handle);
                result.resume_process.ntstatus = static_cast<std::uint32_t>(resume_status);
                result.resume_process.success = resume_status >= 0;
                if (!result.resume_process.success) {
                    // Preserve the first result and report recovery separately.
                    result.resume_retry_process.attempted = true;
                    const LONG retry_status = resume(result.suspend.handle);
                    result.resume_retry_process.ntstatus = static_cast<std::uint32_t>(retry_status);
                    result.resume_retry_process.success = retry_status >= 0;
                }
            }
        } else if (suspend != nullptr) {
            // Do not suspend the child if its matching resume export is unavailable.
            result.suspend_process.prerequisite_error = resolution_error;
        } else if (resume != nullptr) {
            result.resume_process.prerequisite_error = resolution_error;
        }
    }

    const HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    const auto query_system = reinterpret_cast<NtQuerySystemInformationFn>(
        ntdll == nullptr ? nullptr : GetProcAddress(ntdll, "NtQuerySystemInformation"));
    if (query_system == nullptr) {
        result.query_system_information.resolution_error = NtdllResolutionError(ntdll);
    } else {
        result.query_system_information.attempted = true;
        LONG system_status = 0;
        ULONG buffer_size = 1024 * 1024;
        std::vector<std::uint8_t> buffer(buffer_size);
        for (unsigned attempt = 0; attempt < 8; ++attempt) {
            ULONG required = 0;
            system_status = query_system(kSystemExtendedHandleInformation, buffer.data(), buffer_size, &required);
            if (static_cast<std::uint32_t>(system_status) != kStatusInfoLengthMismatch || required <= buffer_size) break;
            if (required > 128U * 1024U * 1024U) break;
            buffer_size = required;
            buffer.resize(buffer_size);
        }
        result.query_system_information.ntstatus = static_cast<std::uint32_t>(system_status);
        result.query_system_information.success = system_status >= 0;
    }
    CloseOpenResult(result.combined);
    CloseOpenResult(result.query);
    CloseOpenResult(result.read);
    CloseOpenResult(result.write);
    CloseOpenResult(result.duplicate);
    CloseOpenResult(result.suspend);
    CloseOpenResult(result.create_thread);
}

std::string BoolJson(bool value) { return value ? "true" : "false"; }

void WriteOpenJson(std::ostringstream& out, const OpenResult& item) {
    out << "{\"attempted\":" << BoolJson(item.attempted)
        << ",\"access_mask\":" << item.access
        << ",\"success\":" << BoolJson(item.Ok())
        << ",\"win32_error\":" << item.error << '}';
}

void WriteApiJson(std::ostringstream& out, const ApiResult& item) {
    out << "{\"attempted\":" << BoolJson(item.attempted)
        << ",\"success\":" << BoolJson(item.success)
        << ",\"win32_error\":" << item.win32_error
        << ",\"validation_error\":" << item.validation_error
        << ",\"resolution_error\":" << item.resolution_error
        << ",\"prerequisite_error\":" << item.prerequisite_error
        << ",\"ntstatus_u32\":" << item.ntstatus << '}';
}

std::string BuildJson(const ProbeResults& result) {
    std::ostringstream out;
    out << "{\n"
        << "  \"format\":\"sbxstate-probe\",\n"
        << "  \"format_version\":2,\n"
        << "  \"architecture\":\"" << (sizeof(void*) == 8 ? "x64" : "x86") << "\",\n"
        << "  \"probe_pid\":" << GetCurrentProcessId() << ",\n"
        << "  \"child_pid\":" << result.child_pid << ",\n"
        << "  \"child_launched\":" << BoolJson(result.child_launched) << ",\n"
        << "  \"child_ready\":" << BoolJson(result.child_ready) << ",\n"
        << "  \"child_exited_before_ready\":" << BoolJson(result.child_exited_before_ready) << ",\n"
        << "  \"child_exit_code_available\":" << BoolJson(result.child_exit_code_available) << ",\n"
        << "  \"child_exit_code\":" << result.child_exit_code << ",\n"
        << "  \"child_setup_win32_error\":" << result.child_setup_error << ",\n"
        << "  \"child_cleanup_attempted\":" << BoolJson(result.child_cleanup_attempted) << ",\n"
        << "  \"child_cleanup_success\":" << BoolJson(result.child_cleanup_success) << ",\n"
        << "  \"child_termination_attempt_win32_error\":" << result.child_termination_attempt_error << ",\n"
        << "  \"child_cleanup_win32_error\":" << result.child_cleanup_error << ",\n"
        << "  \"work_directory_cleanup_attempted\":" << BoolJson(result.work_directory_cleanup_attempted) << ",\n"
        << "  \"work_directory_cleanup_success\":" << BoolJson(result.work_directory_cleanup_success) << ",\n"
        << "  \"work_directory_preserved\":" << BoolJson(result.work_directory_preserved) << ",\n"
        << "  \"work_directory_cleanup_error\":" << result.work_directory_cleanup_error << ",\n"
        << "  \"open_process\":{\n"
        << "    \"combined\":"; WriteOpenJson(out, result.combined); out << ",\n"
        << "    \"query_information\":"; WriteOpenJson(out, result.query); out << ",\n"
        << "    \"read_memory\":"; WriteOpenJson(out, result.read); out << ",\n"
        << "    \"write_memory_and_operation\":"; WriteOpenJson(out, result.write); out << ",\n"
        << "    \"duplicate_handle\":"; WriteOpenJson(out, result.duplicate); out << ",\n"
        << "    \"suspend_resume\":"; WriteOpenJson(out, result.suspend); out << ",\n"
        << "    \"create_thread\":"; WriteOpenJson(out, result.create_thread); out << "\n  },\n"
        << "  \"apis\":{\n"
        << "    \"ReadProcessMemory\":"; WriteApiJson(out, result.read_memory); out << ",\n"
        << "    \"VirtualQueryEx_child_allocation\":"; WriteApiJson(out, result.child_memory_allocation); out << ",\n"
        << "    \"ReadProcessMemory_write_backup\":"; WriteApiJson(out, result.write_memory_backup); out << ",\n"
        << "    \"WriteProcessMemory\":"; WriteApiJson(out, result.write_memory); out << ",\n"
        << "    \"WriteProcessMemory_restore\":"; WriteApiJson(out, result.restore_memory); out << ",\n"
        << "    \"NtQueryVirtualMemory\":"; WriteApiJson(out, result.query_virtual_memory); out << ",\n"
        << "    \"NtQuerySystemInformation_SystemExtendedHandleInformation\":"; WriteApiJson(out, result.query_system_information); out << ",\n"
        << "    \"DuplicateHandle\":"; WriteApiJson(out, result.duplicate_handle); out << ",\n"
        << "    \"NtSuspendProcess\":"; WriteApiJson(out, result.suspend_process); out << ",\n"
        << "    \"NtResumeProcess\":"; WriteApiJson(out, result.resume_process); out << ",\n"
        << "    \"NtResumeProcess_retry\":"; WriteApiJson(out, result.resume_retry_process); out << "\n  }\n}\n";
    return out.str();
}

void RequestChildExit(const fs::path& work_directory) {
    DWORD ignored = ERROR_SUCCESS;
    (void)WriteAtomicText(work_directory / L"stop-child.txt", "stop\n", ignored);
}

int RunProbe() {
    ProbeResults result;
    DWORD temp_error = ERROR_SUCCESS;
    DWORD exe_error = ERROR_SUCCESS;
    const fs::path temp = GetTemporaryDirectory(temp_error);
    const fs::path exe = GetExecutablePath(exe_error);
    DWORD error = ERROR_SUCCESS;
    if (temp.empty()) error = temp_error;
    else if (exe.empty()) error = exe_error;
    fs::path work_directory;
    bool work_directory_created = false;
    bool work_directory_safe_to_remove = true;
    PROCESS_INFORMATION child{};
    if (temp.empty() || exe.empty() || !TryCreateWorkDirectory(temp, work_directory, error)) {
        result.child_setup_error = error == ERROR_SUCCESS ? ERROR_PATH_NOT_FOUND : error;
    } else {
        work_directory_created = true;
        std::wstring command = QuoteArgument(exe.wstring()) + L" --child " + QuoteArgument(work_directory.wstring());
        std::vector<wchar_t> mutable_command(command.begin(), command.end());
        mutable_command.push_back(L'\0');
        STARTUPINFOW startup{};
        startup.cb = sizeof(startup);
        const BOOL launched = CreateProcessW(exe.c_str(), mutable_command.data(), nullptr, nullptr,
            FALSE, CREATE_NO_WINDOW, nullptr, work_directory.c_str(), &startup, &child);
        result.child_launched = launched != FALSE;
        if (!launched) {
            result.child_setup_error = GetLastError();
        } else {
            result.child_pid = child.dwProcessId;
            const fs::path ready_file = work_directory / L"child-ready.txt";
            const ULONGLONG deadline = GetTickCount64() + 10000;
            while (GetTickCount64() < deadline) {
                const DWORD child_state = WaitForSingleObject(child.hProcess, 0);
                if (child_state == WAIT_FAILED) {
                    result.child_setup_error = GetLastError();
                    break;
                }
                if (child_state == WAIT_OBJECT_0) {
                    result.child_exited_before_ready = true;
                    if (GetExitCodeProcess(child.hProcess, &result.child_exit_code))
                        result.child_exit_code_available = true;
                    else
                        result.child_setup_error = GetLastError();
                    break;
                }
                if (child_state != WAIT_TIMEOUT) {
                    result.child_setup_error = ERROR_GEN_FAILURE;
                    break;
                }
                std::error_code ec;
                if (fs::exists(ready_file, ec) && !ec) {
                    std::ifstream ready(ready_file, std::ios::binary);
                    bool protocol_valid = ParseHexLine(ready, result.remote_memory) &&
                                          ParseHexLine(ready, result.remote_event);
                    if (protocol_valid) {
                        char trailing = '\0';
                        if (ready.get(trailing)) protocol_valid = false;
                        else if (ready.bad() || !ready.eof()) {
                            protocol_valid = false;
                            result.child_setup_error = ERROR_READ_FAULT;
                        }
                    }
                    if (ready.bad() || (ready.fail() && !ready.eof()))
                        result.child_setup_error = ERROR_READ_FAULT;
                    result.child_ready = protocol_valid && result.remote_memory != 0 && result.remote_event != 0;
                    if (!result.child_ready && result.child_setup_error == ERROR_SUCCESS)
                        result.child_setup_error = ERROR_INVALID_DATA;
                    break;
                }
                Sleep(50);
            }
            if (!result.child_ready && !result.child_exited_before_ready &&
                result.child_setup_error == ERROR_SUCCESS) {
                const DWORD child_state = WaitForSingleObject(child.hProcess, 0);
                if (child_state == WAIT_TIMEOUT) result.child_setup_error = ERROR_TIMEOUT;
                else if (child_state == WAIT_FAILED) result.child_setup_error = GetLastError();
                else if (child_state == WAIT_OBJECT_0) {
                    result.child_exited_before_ready = true;
                    if (GetExitCodeProcess(child.hProcess, &result.child_exit_code))
                        result.child_exit_code_available = true;
                    else
                        result.child_setup_error = GetLastError();
                } else result.child_setup_error = ERROR_GEN_FAILURE;
            }
            ProbeTarget(result);
            const bool resumed = result.resume_process.success || result.resume_retry_process.success;
            const bool may_be_suspended = result.suspend_process.success && !resumed;
            if (!may_be_suspended) RequestChildExit(work_directory);
            DWORD child_wait = WaitForSingleObject(child.hProcess, 5000);
            if (child_wait != WAIT_OBJECT_0) {
                result.child_cleanup_attempted = true;
                if (!TerminateProcess(child.hProcess, 1))
                    result.child_termination_attempt_error = GetLastError();
                child_wait = WaitForSingleObject(child.hProcess, 5000);
                if (child_wait != WAIT_OBJECT_0)
                    result.child_cleanup_error = child_wait == WAIT_FAILED ? GetLastError() : ERROR_TIMEOUT;
            }
            result.child_cleanup_success = child_wait == WAIT_OBJECT_0;
            work_directory_safe_to_remove = result.child_cleanup_success;
            CloseHandle(child.hThread);
            CloseHandle(child.hProcess);
        }
    }

    if (work_directory_created && work_directory_safe_to_remove) {
        result.work_directory_cleanup_attempted = true;
        std::error_code ec;
        fs::remove_all(work_directory, ec);
        result.work_directory_cleanup_success = !ec;
        if (ec) {
            result.work_directory_cleanup_error = ec.value();
            result.work_directory_preserved = true;
            std::wcerr << L"Could not fully remove probe directory (filesystem error=" << ec.value()
                       << L"): " << work_directory.wstring() << L"\n";
        }
    } else if (work_directory_created && !work_directory_safe_to_remove) {
        result.work_directory_preserved = true;
        std::wcerr << L"Child process termination was not confirmed; preserving probe directory: "
                   << work_directory.wstring() << L"\n";
    }
    const std::string json = BuildJson(result);
    const fs::path output = temp.empty() ? fs::current_path() / L"sbxprobe_result.json"
                                         : temp / L"sbxprobe_result.json";
    DWORD output_error = ERROR_SUCCESS;
    const bool saved = WriteAtomicText(output, json, output_error);
    if (!saved) {
        std::wcerr << L"Could not atomically write probe report (Win32=" << output_error << L").\n";
        return 1;
    }
    std::wcout << L"Probe report: " << output.wstring() << L"\n"
               << L"Child PID: " << result.child_pid << L", ready: "
               << (result.child_ready ? L"yes" : L"no") << L"\n";
    return result.child_launched && result.child_ready && result.child_cleanup_success &&
                   result.work_directory_cleanup_attempted && result.work_directory_cleanup_success
               ? 0
               : 1;
}

} // namespace

int wmain(int argc, wchar_t** argv) {
    if (argc == 3 && std::wstring(argv[1]) == L"--child") return RunChild(fs::path(argv[2]));
    if (argc != 1) {
        std::wcerr << L"Usage: SbxStateProbe.exe\n";
        return 2;
    }
    return RunProbe();
}

#else
int main() { return 2; }
#endif
